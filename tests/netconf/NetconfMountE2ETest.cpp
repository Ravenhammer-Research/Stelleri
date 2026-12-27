#include "core/Datastore.hpp"
#include "core/Plugin.hpp"
#include "core/SchemaContext.hpp"
#include "core/YangLibrary.hpp"
#include "netconf/Server.hpp"

#include <gtest/gtest.h>
#include <libnetconf2-cpp/Enum.hpp>
#include <libnetconf2-cpp/netconf-client.hpp>
#include <libyang-cpp/Context.hpp>
#include <libyang-cpp/DataNode.hpp>
#include <libyang-cpp/Enum.hpp>

#include <array>
#include <atomic>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <thread>
#include <unistd.h>

using namespace stelleri;

namespace {

constexpr auto kSharedConfig = R"(<network-instances xmlns="urn:ietf:params:xml:ns:yang:ietf-network-instance">
  <network-instance>
    <name>red</name>
    <vrf-root>
      <routing xmlns="urn:ietf:params:xml:ns:yang:ietf-routing">
        <control-plane-protocols>
          <control-plane-protocol>
            <type xmlns:rt="urn:ietf:params:xml:ns:yang:ietf-routing">rt:static</type>
            <name>static-red</name>
            <static-routes>
              <ipv4 xmlns="urn:ietf:params:xml:ns:yang:ietf-ipv4-unicast-routing">
                <route>
                  <destination-prefix>198.51.100.0/24</destination-prefix>
                  <next-hop><next-hop-address>192.0.2.1</next-hop-address></next-hop>
                </route>
              </ipv4>
            </static-routes>
          </control-plane-protocol>
        </control-plane-protocols>
      </routing>
    </vrf-root>
  </network-instance>
</network-instances>)";

class NoopPlugin : public Plugin {
public:
    std::string name() const override { return "noop"; }
    std::vector<std::string> roots() const override { return {}; }
    Result<> apply(const std::optional<libyang::DataNode>&, const std::optional<libyang::DataNode>&) override
    {
        return {};
    }
    Result<> provideOperational(std::optional<libyang::DataNode>&, libyang::Context&) override { return {}; }
};

class NetconfMountE2ETest : public ::testing::Test {
protected:
    NetconfMountE2ETest()
        : schema(STELLERI_YANG_DIR)
        , socketPath(std::filesystem::temp_directory_path()
              / ("stelleri-mount-e2e-" + std::to_string(::getpid()) + ".sock"))
        , operationalDir(std::filesystem::temp_directory_path()
              / ("stelleri-mount-e2e-" + std::to_string(::getpid()) + "-operational"))
        , startupPath(std::filesystem::temp_directory_path()
              / ("stelleri-mount-e2e-" + std::to_string(::getpid()) + "-startup.json"))
        , pluginList{&plugin}
        , datastore(schema, pluginList, startupPath, false, operationalDir)
    {
        std::filesystem::remove(socketPath);
        std::filesystem::remove(startupPath);
        std::filesystem::remove_all(operationalDir);
        seedOperational();

        NetconfOptions options;
        options.unixSocketPath = socketPath.string();
        server = std::make_unique<NetconfServer>(schema, datastore, options);
        auto started = server->start();
        if (!started) {
            throw std::runtime_error(started.error().message);
        }

        // Same order as stellerid: operational data (and shared mount
        // contexts) before startup configuration.
        auto loaded = datastore.loadOperational();
        if (!loaded) {
            throw std::runtime_error(loaded.error().message);
        }
        loaded = datastore.loadStartup();
        if (!loaded) {
            throw std::runtime_error(loaded.error().message);
        }

        worker = std::thread([this] {
            while (!stop) {
                [[maybe_unused]] auto unused_1 =server->runOnce(20);
            }
        });
    }

    ~NetconfMountE2ETest() override
    {
        stop = true;
        if (worker.joinable()) {
            worker.join();
        }
        server->stop();
        std::filesystem::remove(socketPath);
        std::filesystem::remove(startupPath);
        std::filesystem::remove_all(operationalDir);
    }

    /// Test fixture data: yang-library below the mount point plus a shared
    /// mount-point entry. Production code never assembles this.
    void seedOperational()
    {
        auto yangLibrary = generateYangLibrary(schema.context());
        ASSERT_TRUE(yangLibrary.has_value()) << "cannot generate yang-library";
        const auto yangLibraryJson = yangLibrary->printStr(libyang::DataFormat::JSON,
            libyang::PrintFlags::Siblings)
                                         .value_or("");

        std::filesystem::create_directories(operationalDir);
        {
            std::ofstream out(operationalDir / "ietf-network-instance.json");
            out << R"({"ietf-network-instance:network-instances":{"network-instance":[{"name":"red","vrf-root":)"
                << yangLibraryJson << "}]}}";
        }
        {
            std::ofstream out(operationalDir / "ietf-yang-schema-mount.json");
            out << R"({"ietf-yang-schema-mount:schema-mounts":{"mount-point":[{"module":"ietf-network-instance","label":"vrf-root","shared-schema":{}}]}})";
        }
    }

    std::unique_ptr<libnetconf::client::Session> connect()
    {
        for (int attempt = 0; attempt < 200; ++attempt) {
            try {
                return libnetconf::client::Session::connectSocket(socketPath.string(), schema.context());
            } catch (const std::exception&) {
                std::this_thread::sleep_for(std::chrono::milliseconds(10));
            }
        }
        return nullptr;
    }

    static std::string print(const std::optional<libyang::DataNode>& node)
    {
        if (!node) {
            return {};
        }
        return node->printStr(libyang::DataFormat::JSON, libyang::PrintFlags::Siblings).value_or("");
    }

    SchemaContext schema;
    NoopPlugin plugin;
    std::filesystem::path socketPath;
    std::filesystem::path operationalDir;
    std::filesystem::path startupPath;
    std::array<Plugin*, 1> pluginList;
    Datastore datastore;
    std::unique_ptr<NetconfServer> server;
    std::atomic<bool> stop{false};
    std::thread worker;
};

TEST_F(NetconfMountE2ETest, SharedMountFromOperationalOverNetconf)
{
    auto session = connect();
    ASSERT_TRUE(session);

    session->editConfig(libnetconf::Datastore::Candidate,
        libnetconf::EditDefaultOp::Merge,
        libnetconf::EditTestOpt::Unknown,
        libnetconf::EditErrorOpt::Stop,
        kSharedConfig);

    auto candidate = session->getData(libnetconf::NmdaDatastore::Candidate);
    ASSERT_TRUE(candidate.has_value());
    const auto json = print(candidate);
    EXPECT_NE(json.find("198.51.100.0"), std::string::npos);
    EXPECT_NE(json.find("vrf-root"), std::string::npos);
}

} // namespace

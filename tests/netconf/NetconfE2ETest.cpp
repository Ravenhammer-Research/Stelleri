#include "core/Datastore.hpp"
#include "core/Plugin.hpp"
#include "core/SchemaContext.hpp"
#include "netconf/Server.hpp"

#include <gtest/gtest.h>
#include <libnetconf2-cpp/Enum.hpp>
#include <libnetconf2-cpp/netconf-client.hpp>
#include <libyang-cpp/DataNode.hpp>

#include <array>
#include <atomic>
#include <chrono>
#include <filesystem>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <thread>
#include <unistd.h>

using namespace netrepo;

namespace {

constexpr auto kMountedEdit = R"(<network-instances xmlns="urn:ietf:params:xml:ns:yang:ietf-network-instance">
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
                  <destination-prefix>203.0.113.0/24</destination-prefix>
                  <next-hop><next-hop-address>192.0.2.1</next-hop-address></next-hop>
                </route>
              </ipv4>
            </static-routes>
          </control-plane-protocol>
        </control-plane-protocols>
      </routing>
    </vrf-root>
    <fib xmlns="urn:netrepo:params:xml:ns:yang:netrepo">10</fib>
  </network-instance>
</network-instances>)";

constexpr auto kInterfaceEdit = R"(<interfaces xmlns="urn:ietf:params:xml:ns:yang:ietf-interfaces">
  <interface>
    <name>em0</name>
    <type xmlns:ianaift="urn:ietf:params:xml:ns:yang:iana-if-type">ianaift:ethernetCsmacd</type>
    <enabled>true</enabled>
    <description>uplink</description>
  </interface>
</interfaces>
)";

class CountingPlugin : public Plugin {
public:
    std::string name() const override { return "counting"; }
    std::vector<std::string> roots() const override { return {"/ietf-interfaces:interfaces"}; }
    Result<> apply(const std::optional<libyang::DataNode>&, const std::optional<libyang::DataNode>&) override
    {
        ++applied;
        return {};
    }
    Result<> provideOperational(std::optional<libyang::DataNode>&, libyang::Context&) override { return {}; }

    int applied = 0;
};

class NetconfE2ETest : public ::testing::Test {
protected:
    NetconfE2ETest()
        : schema(NETREPO_YANG_DIR)
        , socketPath(std::filesystem::temp_directory_path()
              / ("netrepo-e2e-" + std::to_string(::getpid()) + ".sock"))
        , startupPath(std::filesystem::temp_directory_path()
              / ("netrepo-e2e-" + std::to_string(::getpid()) + ".json"))
        , pluginList{&plugin}
        , datastore(schema, pluginList, startupPath, false)
    {
        std::filesystem::remove(socketPath);
        std::filesystem::remove(startupPath);

        // Start the server before loading data: it implements extra YANG
        // modules, and context changes invalidate existing data trees.
        NetconfOptions options;
        options.unixSocketPath = socketPath.string();
        server = std::make_unique<NetconfServer>(schema, datastore, options);
        auto started = server->start();
        if (!started) {
            throw std::runtime_error(started.error().message);
        }

        auto loaded = datastore.loadStartup();
        if (!loaded) {
            throw std::runtime_error(loaded.error().message);
        }
        worker = std::thread([this] {
            while (!stop) {
                (void)server->runOnce(20);
            }
        });
    }

    ~NetconfE2ETest() override
    {
        stop = true;
        if (worker.joinable()) {
            worker.join();
        }
        server->stop();
        std::filesystem::remove(socketPath);
        std::filesystem::remove(startupPath);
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
    CountingPlugin plugin;
    std::filesystem::path socketPath;
    std::filesystem::path startupPath;
    std::array<Plugin*, 1> pluginList;
    Datastore datastore;
    std::unique_ptr<NetconfServer> server;
    std::atomic<bool> stop{false};
    std::thread worker;
};

TEST_F(NetconfE2ETest, ConnectsAndReportsCapabilities)
{
    auto session = connect();
    ASSERT_TRUE(session);
    auto capabilities = session->capabilities();
    EXPECT_FALSE(capabilities.empty());
    bool candidate = false;
    for (const auto& capability : capabilities) {
        if (capability.find("capability:candidate") != std::string::npos) {
            candidate = true;
        }
    }
    EXPECT_TRUE(candidate);
}

TEST_F(NetconfE2ETest, EditConfigAndCommit)
{
    auto session = connect();
    ASSERT_TRUE(session);

    session->editConfig(libnetconf::Datastore::Candidate,
        libnetconf::EditDefaultOp::Merge,
        libnetconf::EditTestOpt::Unknown,
        libnetconf::EditErrorOpt::Stop,
        kInterfaceEdit);

    auto candidate = session->getData(libnetconf::NmdaDatastore::Candidate);
    EXPECT_NE(print(candidate).find("em0"), std::string::npos);

    session->commit();
    EXPECT_EQ(plugin.applied, 1);

    auto running = session->getData(libnetconf::NmdaDatastore::Running);
    EXPECT_NE(print(running).find("em0"), std::string::npos);
}

TEST_F(NetconfE2ETest, DiscardChanges)
{
    auto session = connect();
    ASSERT_TRUE(session);

    session->editConfig(libnetconf::Datastore::Candidate,
        libnetconf::EditDefaultOp::Merge,
        libnetconf::EditTestOpt::Unknown,
        libnetconf::EditErrorOpt::Stop,
        kInterfaceEdit);
    session->discard();

    auto candidate = session->getData(libnetconf::NmdaDatastore::Candidate);
    EXPECT_EQ(print(candidate).find("em0"), std::string::npos);
}

TEST_F(NetconfE2ETest, MountedNetworkInstanceRoundTrip)
{
    auto session = connect();
    ASSERT_TRUE(session);

    session->editConfig(libnetconf::Datastore::Candidate,
        libnetconf::EditDefaultOp::Merge,
        libnetconf::EditTestOpt::Unknown,
        libnetconf::EditErrorOpt::Stop,
        kMountedEdit);
    session->commit();

    auto running = session->getData(libnetconf::NmdaDatastore::Running);
    ASSERT_TRUE(running.has_value());
    const auto json = print(running);
    EXPECT_NE(json.find("203.0.113.0"), std::string::npos);
    EXPECT_NE(json.find("vrf-root"), std::string::npos);
}

TEST_F(NetconfE2ETest, LockIsExclusiveAcrossSessions)
{
    auto first = connect();
    auto second = connect();
    ASSERT_TRUE(first);
    ASSERT_TRUE(second);

    first->rpc_or_action(
        R"(<lock xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><target><candidate/></target></lock>)");

    EXPECT_THROW(second->editConfig(libnetconf::Datastore::Candidate,
                     libnetconf::EditDefaultOp::Merge,
                     libnetconf::EditTestOpt::Unknown,
                     libnetconf::EditErrorOpt::Stop,
                     kInterfaceEdit),
        std::exception);

    first->rpc_or_action(
        R"(<unlock xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><target><candidate/></target></unlock>)");

    EXPECT_NO_THROW(second->editConfig(libnetconf::Datastore::Candidate,
        libnetconf::EditDefaultOp::Merge,
        libnetconf::EditTestOpt::Unknown,
        libnetconf::EditErrorOpt::Stop,
        kInterfaceEdit));
}

TEST_F(NetconfE2ETest, ConfirmedCommitCanBeCancelled)
{
    auto session = connect();
    ASSERT_TRUE(session);

    session->editConfig(libnetconf::Datastore::Candidate,
        libnetconf::EditDefaultOp::Merge,
        libnetconf::EditTestOpt::Unknown,
        libnetconf::EditErrorOpt::Stop,
        kInterfaceEdit);

    session->rpc_or_action(
        R"(<commit xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><confirmed/></commit>)");
    ASSERT_TRUE(datastore.hasPendingConfirmedCommit());

    session->rpc_or_action(
        R"(<cancel-commit xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"/>)");
    EXPECT_FALSE(datastore.hasPendingConfirmedCommit());

    auto running = session->getData(libnetconf::NmdaDatastore::Running);
    EXPECT_EQ(print(running).find("em0"), std::string::npos);
}

} // namespace

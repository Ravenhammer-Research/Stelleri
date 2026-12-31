#include "core/Datastore.hpp"
#include "core/SchemaMount.hpp"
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
#include <format>
#include <string>
#include <thread>
#include <unistd.h>

using namespace stelleri;

namespace {

/// Edit payload built as libyang nodes under the provisioned
/// schema-mount operational data, serialized only at the
/// libnetconf2-cpp string boundary. No hand-written XML, no
/// inline fallback schema.
std::string sharedConfig(libyang::Context& ctx,
    const std::optional<libyang::DataNode>& operational)
{
    OperationalScope scope(operational);
    const std::string route = "/ietf-network-instance:network-instances" "/network-instance[name='red']/vrf-root/ietf-routing:routing" "/control-plane-protocols/control-plane-protocol[type='ietf-routing:static']" "[name='static-red']/static-routes/ietf-ipv4-unicast-routing:ipv4" "/route[destination-prefix='198.51.100.0/24']/next-hop/next-hop-address";
    std::optional<libyang::DataNode> root;
    createPathAcrossMount(ctx, root, route, "192.0.2.1");
    return root->firstSibling()
        .printStr(libyang::DataFormat::XML, libyang::PrintFlags::Siblings)
        .value_or(std::string{});
}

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
              / std::format("stelleri-mount-e2e-{}.sock", ::getpid()))
        , operationalDir(std::filesystem::temp_directory_path()
              / std::format("stelleri-mount-e2e-{}-operational", ::getpid()))
        , startupPath(std::filesystem::temp_directory_path()
              / std::format("stelleri-mount-e2e-{}-startup.json", ::getpid()))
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

    /// Test fixture data: yang-library below the mount point plus a
    /// shared mount-point entry with parent-reference and namespace,
    /// built as data nodes and printed by libyang. Production
    /// provisioning generates the same shape (and fills in the
    /// remaining mount points at load).
    void seedOperational()
    {
        auto yangLibrary = generateYangLibrary(schema.context());
        ASSERT_TRUE(yangLibrary.has_value()) << "cannot generate yang-library";

        std::filesystem::create_directories(operationalDir);
        // yang-library is mounted data; do not insert it as a parent-context
        // child of vrf-root. Compose the seed from libyang-printed content.
        const auto ylJson = yangLibrary->firstSibling()
            .printStr(libyang::DataFormat::JSON, libyang::PrintFlags::Siblings | libyang::PrintFlags::Shrink)
            .value_or("{}");
        const std::string key = "\"ietf-yang-library:yang-library\":";
        const auto pos = ylJson.find(key);
        std::string inner = ylJson;
        if (pos != std::string::npos) {
            inner = ylJson.substr(pos);
            if (!inner.empty() && inner.front() == '{') inner.erase(inner.begin());
            if (!inner.empty() && inner.back() == '}') inner.pop_back();
        }
        {
            std::ofstream out(operationalDir / "ietf-network-instance.json");
            out << "{\"ietf-network-instance:network-instances\":{\"network-instance\":[{\"name\":\"red\",\"vrf-root\":{" << inner << "}}]}}";
        }
        auto mounts = schema.context().newPath(
            "/ietf-yang-schema-mount:schema-mounts"
            "/mount-point[module='ietf-network-instance'][label='vrf-root']"
            "/shared-schema/parent-reference",
            "/ni:network-instances/ni:network-instance/ni:name");
        mounts.newPath("/ietf-yang-schema-mount:schema-mounts"
                       "/namespace[prefix='ni']/uri",
            "urn:ietf:params:xml:ns:yang:ietf-network-instance",
            libyang::CreationOptions::Update);
        {
            std::ofstream out(operationalDir / "ietf-yang-schema-mount.json");
            out << mounts.firstSibling()
                       .printStr(libyang::DataFormat::JSON, libyang::PrintFlags::Siblings)
                       .value_or("");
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

    // The test client shares the server context: mounted edit
    // building and reply parsing run under the provisioned
    // schema-mount operational data, as the real client does.
    const auto operational = datastore.getConfig(DatastoreType::Operational);
    OperationalScope scope(operational);
    session->editConfig(libnetconf::Datastore::Candidate,
        libnetconf::EditDefaultOp::Merge,
        libnetconf::EditTestOpt::Unknown,
        libnetconf::EditErrorOpt::Stop,
        sharedConfig(schema.context(), operational));

    auto candidate = session->getData(libnetconf::NmdaDatastore::Candidate);
    ASSERT_TRUE(candidate.has_value());
    const auto json = print(candidate);
    EXPECT_NE(json.find("198.51.100.0"), std::string::npos);
    EXPECT_NE(json.find("vrf-root"), std::string::npos);
}

} // namespace

#include "client/Netconf.hpp"
#include "core/Datastore.hpp"
#include "core/Plugin.hpp"
#include "core/SchemaContext.hpp"
#include "core/SchemaMount.hpp"
#include "netconf/Server.hpp"

#include <gtest/gtest.h>
#include <libnetconf2-cpp/Enum.hpp>
#include <nc_client.h>
#include <libnetconf2-cpp/netconf-client.hpp>
#include <libyang-cpp/DataNode.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <filesystem>
#include <memory>
#include <optional>
#include <stdexcept>
#include <format>
#include <string>
#include <thread>
#include <utility>
#include <vector>
#include <unistd.h>

using namespace stelleri;

namespace {

/// Edit payloads are built as libyang data nodes and serialized only
/// at the libnetconf2-cpp boundary, whose editConfig/editData take a
/// string. No hand-written XML anywhere in these tests.
std::string serialize(const libyang::DataNode& node)
{
    return node.printStr(libyang::DataFormat::XML, libyang::PrintFlags::Siblings)
        .value_or(std::string{});
}

std::string interfaceEdit(libyang::Context& ctx)
{
    auto root = ctx.newPath("/ietf-interfaces:interfaces/interface[name='em0']/type",
        "iana-if-type:ethernetCsmacd");
    root.newPath("/ietf-interfaces:interfaces/interface[name='em0']/enabled", "true",
        libyang::CreationOptions::Update);
    root.newPath("/ietf-interfaces:interfaces/interface[name='em0']/description", "uplink",
        libyang::CreationOptions::Update);
    return serialize(root.firstSibling());
}

std::string mountedEdit(libyang::Context& ctx,
    const std::optional<libyang::DataNode>& operational)
{
    // Built under the provisioned schema-mount operational data;
    // no inline fallback schema.
    OperationalScope scope(operational);
    const std::string base = "/ietf-network-instance:network-instances" "/network-instance[name='red']";
    auto root = ctx.newPath(std::format("{}/stelleri-fib:fib", base), "10");
    const std::string route = std::format("{}/vrf-root/ietf-routing:routing/control-plane-protocols/control-plane-protocol[type='ietf-routing:static'][name='static-red']/static-routes/ietf-ipv4-unicast-routing:ipv4/route[destination-prefix='203.0.113.0/24']/next-hop/next-hop-address", base);
    {
        std::optional<libyang::DataNode> tree = root;
        createPathAcrossMount(ctx, tree, route, "192.0.2.1",
            libyang::CreationOptions::Update);
        root = *tree;
    }
    return serialize(root.firstSibling());
}

/// One generic RPC input tree, serialized for rpc_or_action.
std::string rpcXml(libyang::Context& ctx, const std::string& path,
    const std::optional<std::string>& value = std::nullopt)
{
    auto node = value ? ctx.newPath(path, *value) : ctx.newPath(path);
    return serialize(node.firstSibling());
}

/// Commit one NACM deny rule for group "*" into rule-list "r1",
/// built as libyang data nodes. Exactly one of `path` (data rule)
/// and `notificationName` (notification rule) is set, matching
/// the rule-type choice in ietf-netconf-acm. The read/write/exec
/// defaults are pinned to permit so the deny rule is the only
/// restriction: write-default otherwise defaults to deny once
/// NACM is configured, which would block the test's own later
/// edits (and the second commitNacmRule call) for any user
/// outside the administrator group.
void commitNacmRule(libyang::Context& ctx,
    libnetconf::client::Session& session,
    const std::string& ruleName,
    const std::string& moduleName,
    const std::optional<std::string>& path,
    const std::optional<std::string>& notificationName,
    const std::string& accessOperations)
{
    if (path.has_value() == notificationName.has_value()) {
        throw std::invalid_argument(
            "commitNacmRule needs exactly one of path/notificationName");
    }
    const std::string list = "/ietf-netconf-acm:nacm/rule-list[name='r1']";
    const std::string rule = std::format("{}/rule[name='{}']", list, ruleName);
    // /ietf-netconf-acm:nacm is nacm:default-deny-all: once NACM
    // is configured, editing it needs an explicit permit rule in
    // the same first commit, or later commitNacmRule calls (and
    // any /nacm edit) are denied.
const std::string permit = std::format("{}/rule[name='permit-nacm']", list);
    auto root = ctx.newPath("/ietf-netconf-acm:nacm/read-default", "permit");
    const std::vector<std::pair<std::string, std::string>> leaves{
        {"/ietf-netconf-acm:nacm/write-default", "permit"},
        {"/ietf-netconf-acm:nacm/exec-default", "permit"},
        {std::format("{}/group", list), "*"},
        {std::format("{}/module-name", rule), moduleName},
        {std::format("{}/access-operations", rule), accessOperations},
        {std::format("{}/action", rule), "deny"},
        {std::format("{}/module-name", permit), "ietf-netconf-acm"},
        {std::format("{}/path", permit), "/ietf-netconf-acm:nacm"},
        {std::format("{}/access-operations", permit), "create update delete read"},
        {std::format("{}/action", permit), "permit"},
    };
    for (const auto& [leafPath, value] : leaves) {
        root.newPath(leafPath, value, libyang::CreationOptions::Update);
    }
    if (path) {
        root.newPath(std::format("{}/path", rule), *path,
            libyang::CreationOptions::Update);
    } else {
        root.newPath(std::format("{}/notification-name", rule), *notificationName,
            libyang::CreationOptions::Update);
    }
    session.editConfig(libnetconf::Datastore::Candidate,
        libnetconf::EditDefaultOp::Merge,
        libnetconf::EditTestOpt::Unknown,
        libnetconf::EditErrorOpt::Stop,
        serialize(root.firstSibling()));
    session.commit();
}

/// True when any flattened running-config entry's path or value
/// contains the needle (structured client result, no XML text).
bool configHas(const std::vector<stelleri::client::ConfigEntry>& entries,
    const std::string& needle)
{
    return std::any_of(entries.begin(), entries.end(),
        [&needle](const stelleri::client::ConfigEntry& entry) {
            return entry.path.find(needle) != std::string::npos
                || entry.value.find(needle) != std::string::npos;
        });
}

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
        : schema(STELLERI_YANG_DIR)
        , socketPath(std::filesystem::temp_directory_path()
              / std::format("stelleri-e2e-{}.sock", ::getpid()))
        , startupPath(std::filesystem::temp_directory_path()
              / std::format("stelleri-e2e-{}.json", ::getpid()))
        , operationalPath(std::filesystem::temp_directory_path()
              / std::format("stelleri-e2e-{}-operational.json", ::getpid()))
        , pluginList{&plugin}
        , datastore(schema, pluginList, startupPath, false, operationalPath)
    {
        std::filesystem::remove(socketPath);
        std::filesystem::remove(startupPath);
        std::filesystem::remove_all(operationalPath);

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
                [[maybe_unused]] auto unused_1 =server->runOnce(20);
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
        std::filesystem::remove_all(operationalPath);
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
    std::filesystem::path operationalPath;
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
    for (const auto& capability : capabilities) {
        EXPECT_EQ(capability.find("capability:notification:1.0"), std::string::npos)
            << "RFC 5277 must not be advertised: " << capability;
    }
}

TEST_F(NetconfE2ETest, EditConfigAndCommit)
{
    auto session = connect();
    ASSERT_TRUE(session);

    session->editConfig(libnetconf::Datastore::Candidate,
        libnetconf::EditDefaultOp::Merge,
        libnetconf::EditTestOpt::Unknown,
        libnetconf::EditErrorOpt::Stop,
        interfaceEdit(schema.context()));

    auto candidate = session->getData(libnetconf::NmdaDatastore::Candidate);
    EXPECT_NE(print(candidate).find("em0"), std::string::npos);

    session->commit();
    EXPECT_EQ(plugin.applied, 1);

    auto running = session->getData(libnetconf::NmdaDatastore::Running);
    EXPECT_NE(print(running).find("em0"), std::string::npos);
}

TEST_F(NetconfE2ETest, OperationalIncludesRunningConfiguration)
{
    auto session = connect();
    ASSERT_TRUE(session);

    session->editConfig(libnetconf::Datastore::Candidate,
        libnetconf::EditDefaultOp::Merge,
        libnetconf::EditTestOpt::Unknown,
        libnetconf::EditErrorOpt::Stop,
        interfaceEdit(schema.context()));
    session->commit();

    // RFC 8342: <operational> holds both applied configuration and state.
    auto operational = session->getData(libnetconf::NmdaDatastore::Operational);
    ASSERT_TRUE(operational.has_value());
    const auto json = print(operational);
    EXPECT_NE(json.find("em0"), std::string::npos);
    EXPECT_NE(json.find("uplink"), std::string::npos);
}

TEST_F(NetconfE2ETest, ApplyLldpEdits)
{
    auto client = stelleri::client::NetconfSession::connectUnix(
        socketPath.string(), STELLERI_YANG_DIR);
    ASSERT_TRUE(client.has_value()) << client.error().message;

    stelleri::client::LldpEdit global;
    global.enabled = false;
    global.systemName = "lab1";
    global.helloTimer = 10;
    auto applied = client->applyLldpEdits({global});
    ASSERT_TRUE(applied.has_value()) << applied.error().message;

    auto config = client->runningConfig();
    ASSERT_TRUE(config.has_value()) << config.error().message;
    EXPECT_TRUE(configHas(*config, "lab1"));
    EXPECT_TRUE(configHas(*config, "hello-timer"));

    stelleri::client::LldpEdit iface;
    iface.interfaceName = "swp0";
    iface.interfaceEnabled = false;
    applied = client->applyLldpEdits({iface});
    ASSERT_TRUE(applied.has_value()) << applied.error().message;

    config = client->runningConfig();
    ASSERT_TRUE(config.has_value()) << config.error().message;
    EXPECT_TRUE(configHas(*config, "swp0"));

    // Deleting a leaf again leaves a valid tree.
    stelleri::client::LldpEdit remove;
    remove.systemName = "";
    remove.remove = true;
    applied = client->applyLldpEdits({remove});
    ASSERT_TRUE(applied.has_value()) << applied.error().message;
    config = client->runningConfig();
    ASSERT_TRUE(config.has_value()) << config.error().message;
    EXPECT_FALSE(configHas(*config, "lab1"));
}

TEST_F(NetconfE2ETest, AclEditAndReadViaClient)
{
    auto client = stelleri::client::NetconfSession::connectUnix(
        socketPath.string(), STELLERI_YANG_DIR);
    ASSERT_TRUE(client.has_value()) << client.error().message;

    stelleri::client::AclEdit edit;
    edit.name = "edge";
    edit.type = "ipv4-acl-type";
    edit.ipfwSet = 28;
    edit.aces = {
        {"allow-tcp", "ipv4", 6, std::nullopt, std::nullopt, "accept"},
        {"deny-rest", "ipv4", std::nullopt, std::nullopt, std::nullopt, "drop"},
    };
    auto applied = client->applyAclEdits({edit});
    ASSERT_TRUE(applied.has_value()) << applied.error().message;

    auto acls = client->acls();
    ASSERT_TRUE(acls.has_value()) << acls.error().message;
    ASSERT_EQ(acls->size(), 1u);
    EXPECT_EQ(acls->front().name, "edge");
    EXPECT_NE(acls->front().type.find("ipv4"), std::string::npos);
    ASSERT_TRUE(acls->front().ipfwSet.has_value());
    EXPECT_EQ(*acls->front().ipfwSet, 28);
    ASSERT_EQ(acls->front().aces.size(), 2u);
    EXPECT_EQ(acls->front().aces.at(0), "allow-tcp");
    EXPECT_EQ(acls->front().aces.at(1), "deny-rest");

    edit.remove = true;
    edit.aces.clear();
    applied = client->applyAclEdits({edit});
    ASSERT_TRUE(applied.has_value()) << applied.error().message;
    acls = client->acls();
    ASSERT_TRUE(acls.has_value()) << acls.error().message;
    EXPECT_TRUE(acls->empty());
}

TEST_F(NetconfE2ETest, AddressAndMtuEditsViaClient)
{
    auto client = stelleri::client::NetconfSession::connectUnix(
        socketPath.string(), STELLERI_YANG_DIR);
    ASSERT_TRUE(client.has_value()) << client.error().message;

    // MTU goes to ietf-ip ipv4/mtu, not a nonexistent ietf-interfaces leaf.
    stelleri::client::InterfaceEdit iface;
    iface.name = "em1";
    iface.mtu = 1400;
    auto applied = client->applyInterfaceEdits({iface});
    ASSERT_TRUE(applied.has_value()) << applied.error().message;

    stelleri::client::AddressEdit v4;
    v4.interface = "em1";
    v4.family = "ipv4";
    v4.ip = "192.0.2.10";
    v4.prefixLength = 24;
    stelleri::client::AddressEdit v6;
    v6.interface = "em1";
    v6.family = "ipv6";
    v6.ip = "2001:db8::10";
    v6.prefixLength = 64;
    applied = client->applyAddressEdits({v4, v6});
    ASSERT_TRUE(applied.has_value()) << applied.error().message;

    const auto hasLeaf = [&client](const std::string& pathPart, const std::string& value) {
        auto entries = client->runningConfig();
        if (!entries) {
            return false;
        }
        for (const auto& entry : *entries) {
            if (entry.path.find(pathPart) != std::string::npos && entry.value == value) {
                return true;
            }
        }
        return false;
    };
    EXPECT_TRUE(hasLeaf("ipv4/mtu", "1400"));
    EXPECT_TRUE(hasLeaf("prefix-length", "24"));
    EXPECT_TRUE(hasLeaf("prefix-length", "64"));

    // Out-of-range prefix is rejected before anything is sent.
    v4.prefixLength = 33;
    EXPECT_FALSE(client->applyAddressEdits({v4}).has_value());

    v4.prefixLength = 24;
    v4.remove = true;
    applied = client->applyAddressEdits({v4});
    ASSERT_TRUE(applied.has_value()) << applied.error().message;
    EXPECT_FALSE(hasLeaf("address[ip='192.0.2.10']", "192.0.2.10"));
    EXPECT_TRUE(hasLeaf("prefix-length", "64"));
}

TEST_F(NetconfE2ETest, StaticRouteEditsViaClient)
{
    auto client = stelleri::client::NetconfSession::connectUnix(
        socketPath.string(), STELLERI_YANG_DIR);
    ASSERT_TRUE(client.has_value()) << client.error().message;

    stelleri::client::StaticRouteEdit route;
    route.protocolName = "static1";
    route.family = "ipv4";
    route.destinationPrefix = "203.0.113.0/24";
    route.gateway = "192.0.2.1";
    stelleri::client::StaticRouteEdit hole;
    hole.protocolName = "static1";
    hole.family = "ipv4";
    hole.destinationPrefix = "198.51.100.0/24";
    hole.specialNextHop = "blackhole";
    auto applied = client->applyStaticRouteEdits({route, hole});
    ASSERT_TRUE(applied.has_value()) << applied.error().message;

    const auto hasLeaf = [&client](const std::string& pathPart, const std::string& value) {
        auto entries = client->runningConfig();
        if (!entries) {
            return false;
        }
        for (const auto& entry : *entries) {
            if (entry.path.find(pathPart) != std::string::npos && entry.value == value) {
                return true;
            }
        }
        return false;
    };
    EXPECT_TRUE(hasLeaf("destination-prefix", "203.0.113.0/24"));
    EXPECT_TRUE(hasLeaf("next-hop-address", "192.0.2.1"));
    EXPECT_TRUE(hasLeaf("special-next-hop", "blackhole"));

    // next-hop-list/receive-style unsupported values are rejected client-side.
    hole.specialNextHop = "receive";
    EXPECT_FALSE(client->applyStaticRouteEdits({hole}).has_value());

    route.remove = true;
    applied = client->applyStaticRouteEdits({route});
    ASSERT_TRUE(applied.has_value()) << applied.error().message;
    EXPECT_FALSE(hasLeaf("destination-prefix", "203.0.113.0/24"));
    EXPECT_TRUE(hasLeaf("destination-prefix", "198.51.100.0/24"));
}

TEST_F(NetconfE2ETest, NetworkInstanceEditsViaClient)
{
    auto client = stelleri::client::NetconfSession::connectUnix(
        socketPath.string(), STELLERI_YANG_DIR);
    ASSERT_TRUE(client.has_value()) << client.error().message;

    stelleri::client::NetworkInstanceEdit blue;
    blue.name = "blue";
    blue.fib = 20;
    blue.firewallSet = 27;
    blue.enabled = true;
    auto applied = client->applyNetworkInstanceEdits({blue});
    ASSERT_TRUE(applied.has_value()) << applied.error().message;

    auto instances = client->networkInstances();
    ASSERT_TRUE(instances.has_value()) << instances.error().message;
    bool found = false;
    for (const auto& instance : *instances) {
        if (instance.name == "blue") {
            found = true;
            EXPECT_EQ(instance.fib, 20u);
        }
    }
    EXPECT_TRUE(found);

    auto entries = client->runningConfig();
    ASSERT_TRUE(entries.has_value());
    bool hasFirewallSet = false;
    for (const auto& entry : *entries) {
        if (entry.path.find("firewall-set") != std::string::npos && entry.value == "27") {
            hasFirewallSet = true;
        }
    }
    EXPECT_TRUE(hasFirewallSet);

    // A second instance (empty vrf-root mount point, provisioned
    // server-side), removed below, proves entry-scoped delete.
    stelleri::client::NetworkInstanceEdit green;
    green.name = "green";
    green.fib = 22;
    applied = client->applyNetworkInstanceEdits({green});
    ASSERT_TRUE(applied.has_value()) << applied.error().message;
    instances = client->networkInstances();
    ASSERT_TRUE(instances.has_value());
    EXPECT_TRUE(std::any_of(instances->begin(), instances->end(),
        [](const stelleri::client::NetworkInstance& i) {
            return i.name == "green" && i.fib == 22;
        }));

    // Unsupported root-type is rejected client-side.
    green.rootType = "bogus";
    green.name = "bogus1";
    EXPECT_FALSE(client->applyNetworkInstanceEdits({green}).has_value());

    blue.remove = true;
    applied = client->applyNetworkInstanceEdits({blue});
    ASSERT_TRUE(applied.has_value()) << applied.error().message;
    instances = client->networkInstances();
    ASSERT_TRUE(instances.has_value());
    EXPECT_FALSE(std::any_of(instances->begin(), instances->end(),
        [](const stelleri::client::NetworkInstance& i) { return i.name == "blue"; }));
    EXPECT_TRUE(std::any_of(instances->begin(), instances->end(),
        [](const stelleri::client::NetworkInstance& i) { return i.name == "green"; }));
}

TEST_F(NetconfE2ETest, InterfaceMediaBindingViaClient)
{
    auto client = stelleri::client::NetconfSession::connectUnix(
        socketPath.string(), STELLERI_YANG_DIR);
    ASSERT_TRUE(client.has_value()) << client.error().message;

    // Referenced instance must exist for the leafref validation.
    stelleri::client::NetworkInstanceEdit instance;
    instance.name = "blue";
    instance.fib = 20;
    auto applied = client->applyNetworkInstanceEdits({instance});
    ASSERT_TRUE(applied.has_value()) << applied.error().message;

    stelleri::client::InterfaceEdit iface;
    iface.name = "em2";
    iface.media = "1000baseT";
    iface.mediaOptions = {"full-duplex", "flowcontrol"};
    iface.capabilities = {"tso4", "-rxcsum"};
    iface.networkInstance = "blue";
    iface.managed = false;
    applied = client->applyInterfaceEdits({iface});
    ASSERT_TRUE(applied.has_value()) << applied.error().message;

    auto entries = client->runningConfig();
    ASSERT_TRUE(entries.has_value());
    const auto hasLeaf = [&entries](const std::string& pathPart, const std::string& value) {
        for (const auto& entry : *entries) {
            if (entry.path.find(pathPart) != std::string::npos && entry.value == value) {
                return true;
            }
        }
        return false;
    };
    EXPECT_TRUE(hasLeaf("stelleri-interfaces:media", "1000baseT"));
    EXPECT_TRUE(hasLeaf("media-options", "full-duplex"));
    EXPECT_TRUE(hasLeaf("media-options", "flowcontrol"));
    EXPECT_TRUE(hasLeaf("capabilities", "tso4"));
    EXPECT_TRUE(hasLeaf("capabilities", "-rxcsum"));
    EXPECT_TRUE(hasLeaf("bind-ni-name", "blue"));
    EXPECT_TRUE(hasLeaf("managed", "false"));
}

TEST_F(NetconfE2ETest, DiscardChanges)
{
    auto session = connect();
    ASSERT_TRUE(session);

    session->editConfig(libnetconf::Datastore::Candidate,
        libnetconf::EditDefaultOp::Merge,
        libnetconf::EditTestOpt::Unknown,
        libnetconf::EditErrorOpt::Stop,
        interfaceEdit(schema.context()));
    session->discard();

    auto candidate = session->getData(libnetconf::NmdaDatastore::Candidate);
    EXPECT_EQ(print(candidate).find("em0"), std::string::npos);
}

TEST_F(NetconfE2ETest, CopyConfigCandidateToStartupViaClient)
{
    auto client = stelleri::client::NetconfSession::connectUnix(
        socketPath.string(), STELLERI_YANG_DIR);
    ASSERT_TRUE(client.has_value()) << client.error().message;

    stelleri::client::NetworkInstanceEdit instance;
    instance.name = "copytest";
    instance.fib = 7;
    auto applied = client->applyNetworkInstanceEdits({instance});
    ASSERT_TRUE(applied.has_value()) << applied.error().message;

    auto copied = client->copyConfig("candidate", "startup");
    ASSERT_TRUE(copied.has_value()) << copied.error().message;
}

TEST_F(NetconfE2ETest, MountedNetworkInstanceRoundTrip)
{
    auto session = connect();
    ASSERT_TRUE(session);

    const auto operational = datastore.getConfig(DatastoreType::Operational);
    OperationalScope scope(operational);
    session->editConfig(libnetconf::Datastore::Candidate,
        libnetconf::EditDefaultOp::Merge,
        libnetconf::EditTestOpt::Unknown,
        libnetconf::EditErrorOpt::Stop,
        mountedEdit(schema.context(), operational));
    session->commit();

    auto running = session->getData(libnetconf::NmdaDatastore::Running);
    ASSERT_TRUE(running.has_value());
    const auto json = print(running);
    EXPECT_NE(json.find("203.0.113.0"), std::string::npos);
    EXPECT_NE(json.find("vrf-root"), std::string::npos);
}

TEST_F(NetconfE2ETest, WithDefaultsModes)
{
    auto session = connect();
    ASSERT_TRUE(session);

    session->editConfig(libnetconf::Datastore::Candidate,
        libnetconf::EditDefaultOp::Merge,
        libnetconf::EditTestOpt::Unknown,
        libnetconf::EditErrorOpt::Stop,
        interfaceEdit(schema.context()));

    auto getConfig = [this](const std::optional<std::string>& mode) {
        auto rpc = schema.context().newPath("/ietf-netconf:get-config/source/candidate");
        if (mode) {
            rpc.newPath("/ietf-netconf:get-config/ietf-netconf-with-defaults:with-defaults",
                *mode, libyang::CreationOptions::Update);
        }
        return serialize(rpc.firstSibling());
    };

    auto explicitReply = session->rpc_or_action(getConfig(std::nullopt));
    ASSERT_TRUE(explicitReply.has_value());
    EXPECT_EQ(print(explicitReply).find("managed"), std::string::npos);

    auto allReply = session->rpc_or_action(getConfig("report-all"));
    ASSERT_TRUE(allReply.has_value());
    EXPECT_NE(print(allReply).find("managed"), std::string::npos);

    auto trimReply = session->rpc_or_action(getConfig("trim"));
    ASSERT_TRUE(trimReply.has_value());
    EXPECT_EQ(print(trimReply).find("managed"), std::string::npos);
}

TEST_F(NetconfE2ETest, KillSession)
{
    auto admin = connect();
    ASSERT_TRUE(admin);
    ASSERT_EQ(server->sessionCount(), 1u);

    // A raw client gets its own schema context: libnetconf2's
    // client connect recompiles the context it is given
    // (nc_ctx_check_and_fill), which frees compiled schema nodes
    // the server's datastore trees still reference when the
    // server context is shared (heap-use-after-free in
    // Datastore teardown, ASan-verified).
    SchemaContext victimSchema(STELLERI_YANG_DIR);
    nc_session* victim = nc_connect_unix(socketPath.string().c_str(),
        retrieveContext(victimSchema.context()));
    ASSERT_NE(victim, nullptr);
    for (int i = 0; i < 200 && server->sessionCount() < 2; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    ASSERT_EQ(server->sessionCount(), 2u);
    const auto victimId = nc_session_get_id(victim);

    EXPECT_NO_THROW(admin->rpc_or_action(rpcXml(schema.context(),
        "/ietf-netconf:kill-session/session-id", std::to_string(victimId))));

    for (int i = 0; i < 200 && server->sessionCount() > 1; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    EXPECT_EQ(server->sessionCount(), 1u);
    nc_session_free(victim, nullptr);
}

TEST_F(NetconfE2ETest, EditDataOperational)
{
    auto session = connect();
    ASSERT_TRUE(session);

    // NACM counters are mandatory config-false leaves: provide the full
    // schema-complete subtree so operational validation succeeds.
    auto nacm = schema.context().newPath(
        "/ietf-netconf-acm:nacm/denied-operations", "9");
    nacm.newPath("/ietf-netconf-acm:nacm/denied-data-writes", "0");
    nacm.newPath("/ietf-netconf-acm:nacm/denied-notifications", "0");
    session->editData(libnetconf::NmdaDatastore::Operational, serialize(nacm.firstSibling()));

    auto operational = session->getData(libnetconf::NmdaDatastore::Operational);
    ASSERT_TRUE(operational.has_value());
    EXPECT_NE(print(operational).find("denied-operations"), std::string::npos);

    // Operational-only data is not part of the running configuration.
    auto running = session->getData(libnetconf::NmdaDatastore::Running);
    EXPECT_EQ(print(running).find("denied-operations"), std::string::npos);
}

TEST_F(NetconfE2ETest, EnforcesMaxSessions)
{
    server->setMaxSessions(1);
    auto first = connect();
    ASSERT_TRUE(first);

    // Own context for the raw client, as in KillSession: sharing
    // the server context lets the client connect recompile it
    // and free schema nodes under the datastore's trees.
    SchemaContext secondSchema(STELLERI_YANG_DIR);
    nc_session* second = nc_connect_unix(socketPath.string().c_str(),
        retrieveContext(secondSchema.context()));
    if (second) {
        nc_session_free(second, nullptr);
    }
    EXPECT_EQ(server->sessionCount(), 1u);
    EXPECT_NO_THROW(first->getData(libnetconf::NmdaDatastore::Running));
}

TEST_F(NetconfE2ETest, IdleTimeoutTerminatesSession)
{
    server->setIdleTimeout(1);
    auto session = connect();
    ASSERT_TRUE(session);

    bool terminated = false;
    for (int i = 0; i < 80; ++i) {
        if (server->sessionCount() == 0) {
            terminated = true;
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    EXPECT_TRUE(terminated);
    EXPECT_THROW(session->getData(libnetconf::NmdaDatastore::Running), std::exception);
}

TEST_F(NetconfE2ETest, StreamSubscriptionDeliversConfigChange)
{
    auto client = stelleri::client::NetconfSession::connectUnix(
        socketPath.string(), STELLERI_YANG_DIR);
    ASSERT_TRUE(client.has_value()) << client.error().message;

    stelleri::client::SubscriptionRequest request;
    request.stream = "NETCONF";
    request.streamXpathFilter = "/ietf-netconf-notifications:netconf-config-change";
    auto established = client->establishSubscription(request);
    ASSERT_TRUE(established.has_value()) << established.error().message;
    EXPECT_NE(established->id, 0u);
    EXPECT_EQ(server->subscriptionCount(), 1u);

    stelleri::client::InterfaceEdit iface;
    iface.name = "em0";
    iface.description = "uplink";
    auto applied = client->applyInterfaceEdits({iface});
    ASSERT_TRUE(applied.has_value()) << applied.error().message;

    auto notification = client->pollNotification(5000);
    ASSERT_TRUE(notification.has_value()) << notification.error().message;
    ASSERT_TRUE(notification->has_value());
    EXPECT_EQ((*notification)->name, "netconf-config-change");

    auto deleted = client->deleteSubscription(established->id);
    ASSERT_TRUE(deleted.has_value()) << deleted.error().message;
    EXPECT_EQ(server->subscriptionCount(), 0u);
}

TEST_F(NetconfE2ETest, StreamSubscriptionRejectsBadStreamAndFilter)
{
    auto client = stelleri::client::NetconfSession::connectUnix(
        socketPath.string(), STELLERI_YANG_DIR);
    ASSERT_TRUE(client.has_value()) << client.error().message;

    stelleri::client::SubscriptionRequest badStream;
    badStream.stream = "route-change";
    EXPECT_FALSE(client->establishSubscription(badStream).has_value());

    // An XPath that selects no notification is rejected at subscribe time.
    stelleri::client::SubscriptionRequest badFilter;
    badFilter.stream = "NETCONF";
    badFilter.streamXpathFilter = "/ietf-interfaces:interfaces";
    EXPECT_FALSE(client->establishSubscription(badFilter).has_value());
    EXPECT_EQ(server->subscriptionCount(), 0u);
}

TEST_F(NetconfE2ETest, StreamReplayDeliversLoggedNotifications)
{
    // Generate a logged config-change before subscribing.
    auto actor = stelleri::client::NetconfSession::connectUnix(
        socketPath.string(), STELLERI_YANG_DIR);
    ASSERT_TRUE(actor.has_value()) << actor.error().message;
    stelleri::client::InterfaceEdit iface;
    iface.name = "em0";
    iface.description = "before-subscribe";
    ASSERT_TRUE(actor->applyInterfaceEdits({iface}).has_value());

    auto client = stelleri::client::NetconfSession::connectUnix(
        socketPath.string(), STELLERI_YANG_DIR);
    ASSERT_TRUE(client.has_value()) << client.error().message;
    stelleri::client::SubscriptionRequest request;
    request.stream = "NETCONF";
    request.streamXpathFilter = "/ietf-netconf-notifications:netconf-config-change";
    request.replayStartTime = "1970-01-01T00:00:00Z";
    auto established = client->establishSubscription(request);
    ASSERT_TRUE(established.has_value()) << established.error().message;
    // Replay asked from before the log existed: revision is reported.
    EXPECT_FALSE(established->replayStartTimeRevision.empty());

    bool sawConfigChange = false;
    bool sawReplayCompleted = false;
    for (int i = 0; i < 10 && !sawReplayCompleted; ++i) {
        auto notification = client->pollNotification(5000);
        ASSERT_TRUE(notification.has_value()) << notification.error().message;
        ASSERT_TRUE(notification->has_value());
        sawConfigChange = sawConfigChange
            || (*notification)->name == "netconf-config-change";
        sawReplayCompleted = (*notification)->name == "replay-completed";
    }
    EXPECT_TRUE(sawConfigChange);
    EXPECT_TRUE(sawReplayCompleted);
}

TEST_F(NetconfE2ETest, ModifySubscriptionChangesFilter)
{
    auto client = stelleri::client::NetconfSession::connectUnix(
        socketPath.string(), STELLERI_YANG_DIR);
    ASSERT_TRUE(client.has_value()) << client.error().message;

    stelleri::client::SubscriptionRequest request;
    request.stream = "NETCONF";
    request.streamXpathFilter = "/ietf-netconf-notifications:netconf-session-start";
    auto established = client->establishSubscription(request);
    ASSERT_TRUE(established.has_value()) << established.error().message;

    stelleri::client::SubscriptionRequest modified;
    modified.stream = "NETCONF";
    modified.streamXpathFilter = "/ietf-netconf-notifications:netconf-config-change";
    auto result = client->modifySubscription(established->id, modified);
    ASSERT_TRUE(result.has_value()) << result.error().message;

    // subscription-modified is delivered on the subscription itself.
    auto notification = client->pollNotification(5000);
    ASSERT_TRUE(notification.has_value()) << notification.error().message;
    ASSERT_TRUE(notification->has_value());
    EXPECT_EQ((*notification)->name, "subscription-modified");
}

TEST_F(NetconfE2ETest, YangPushPeriodic)
{
    auto client = stelleri::client::NetconfSession::connectUnix(
        socketPath.string(), STELLERI_YANG_DIR);
    ASSERT_TRUE(client.has_value()) << client.error().message;

    stelleri::client::SubscriptionRequest request;
    request.datastore = "operational";
    request.datastoreXpathFilter = "/ietf-interfaces:interfaces";
    request.trigger.kind = stelleri::client::YangPushTrigger::Kind::Periodic;
    request.trigger.periodCentiseconds = 100; // 1 second
    auto established = client->establishSubscription(request);
    ASSERT_TRUE(established.has_value()) << established.error().message;

    auto notification = client->pollNotification(5000);
    ASSERT_TRUE(notification.has_value()) << notification.error().message;
    ASSERT_TRUE(notification->has_value());
    EXPECT_EQ((*notification)->name, "push-update");
    ASSERT_TRUE((*notification)->subscriptionId.has_value());
    EXPECT_EQ(*(*notification)->subscriptionId, established->id);
}

TEST_F(NetconfE2ETest, YangPushOnChangeAndResync)
{
    auto client = stelleri::client::NetconfSession::connectUnix(
        socketPath.string(), STELLERI_YANG_DIR);
    ASSERT_TRUE(client.has_value()) << client.error().message;

    stelleri::client::SubscriptionRequest request;
    request.datastore = "running";
    request.datastoreXpathFilter = "/ietf-interfaces:interfaces";
    request.trigger.kind = stelleri::client::YangPushTrigger::Kind::OnChange;
    request.trigger.syncOnStart = true;
    auto established = client->establishSubscription(request);
    ASSERT_TRUE(established.has_value()) << established.error().message;

    auto initial = client->pollNotification(5000);
    ASSERT_TRUE(initial.has_value()) << initial.error().message;
    ASSERT_TRUE(initial->has_value());
    EXPECT_EQ((*initial)->name, "push-update");

    stelleri::client::InterfaceEdit iface;
    iface.name = "em0";
    iface.description = "changed";
    ASSERT_TRUE(client->applyInterfaceEdits({iface}).has_value());

    auto change = client->pollNotification(5000);
    ASSERT_TRUE(change.has_value()) << change.error().message;
    ASSERT_TRUE(change->has_value());
    EXPECT_EQ((*change)->name, "push-change-update");
    EXPECT_FALSE((*change)->changes.empty());

    ASSERT_TRUE(client->resyncSubscription(established->id).has_value());
    auto resynced = client->pollNotification(5000);
    ASSERT_TRUE(resynced.has_value()) << resynced.error().message;
    ASSERT_TRUE(resynced->has_value());
    EXPECT_EQ((*resynced)->name, "push-update");
}

TEST_F(NetconfE2ETest, SubscriptionOperationalState)
{
    auto client = stelleri::client::NetconfSession::connectUnix(
        socketPath.string(), STELLERI_YANG_DIR);
    ASSERT_TRUE(client.has_value()) << client.error().message;

    stelleri::client::SubscriptionRequest request;
    request.stream = "NETCONF";
    auto established = client->establishSubscription(request);
    ASSERT_TRUE(established.has_value()) << established.error().message;

    auto subscriptions = client->subscriptions();
    ASSERT_TRUE(subscriptions.has_value()) << subscriptions.error().message;
    ASSERT_EQ(subscriptions->size(), 1u);
    EXPECT_EQ(subscriptions->front().id, established->id);
    EXPECT_EQ(subscriptions->front().stream, "NETCONF");

    auto session = connect();
    ASSERT_TRUE(session);
    auto operational = session->getData(libnetconf::NmdaDatastore::Operational);
    const auto json = print(operational);
    EXPECT_NE(json.find("streams"), std::string::npos) << json;
    EXPECT_NE(json.find("replay-support"), std::string::npos) << json;
    EXPECT_NE(json.find("datastore-capabilities"), std::string::npos) << json;
}

TEST_F(NetconfE2ETest, CopyConfigToRunningReconciles)
{
    auto client = stelleri::client::NetconfSession::connectUnix(
        socketPath.string(), STELLERI_YANG_DIR);
    ASSERT_TRUE(client.has_value()) << client.error().message;

    stelleri::client::InterfaceEdit iface;
    iface.name = "em0";
    iface.description = "copied";
    ASSERT_TRUE(client->applyInterfaceEdits({iface}).has_value());
    ASSERT_TRUE(client->copyConfig("running", "startup").has_value());

    iface.description = "changed";
    ASSERT_TRUE(client->applyInterfaceEdits({iface}).has_value());
    auto copied = client->copyConfig("startup", "running");
    ASSERT_TRUE(copied.has_value()) << copied.error().message;

    auto config = client->runningConfig();
    ASSERT_TRUE(config.has_value()) << config.error().message;
    EXPECT_TRUE(configHas(*config, "copied"));
    EXPECT_FALSE(configHas(*config, "changed"));
}

TEST_F(NetconfE2ETest, NacmDeniesNotificationDelivery)
{
    auto session = connect();
    ASSERT_TRUE(session);
    commitNacmRule(schema.context(), *session, "deny-config-change",
        "ietf-netconf-notifications", std::nullopt, "netconf-config-change", "exec");

    auto client = stelleri::client::NetconfSession::connectUnix(
        socketPath.string(), STELLERI_YANG_DIR);
    ASSERT_TRUE(client.has_value()) << client.error().message;
    stelleri::client::SubscriptionRequest request;
    request.stream = "NETCONF";
    request.streamXpathFilter = "/ietf-netconf-notifications:netconf-config-change";
    ASSERT_TRUE(client->establishSubscription(request).has_value());

    stelleri::client::InterfaceEdit iface;
    iface.name = "em0";
    iface.description = "hidden";
    ASSERT_TRUE(client->applyInterfaceEdits({iface}).has_value());

    auto notification = client->pollNotification(1000);
    ASSERT_TRUE(notification.has_value()) << notification.error().message;
    EXPECT_FALSE(notification->has_value())
        << "NACM-denied notification was delivered";
}

TEST_F(NetconfE2ETest, NacmDeniesReadAndDescendantDelete)
{
    auto session = connect();
    ASSERT_TRUE(session);
    session->editConfig(libnetconf::Datastore::Candidate,
        libnetconf::EditDefaultOp::Merge,
        libnetconf::EditTestOpt::Unknown,
        libnetconf::EditErrorOpt::Stop,
        interfaceEdit(schema.context()));
    session->commit();

    commitNacmRule(schema.context(), *session, "deny-em0-read",
        "ietf-interfaces",
        "/ietf-interfaces:interfaces/interface[name='em0']", std::nullopt, "read");
    auto running = session->getData(libnetconf::NmdaDatastore::Running);
    const auto printed = print(running);
    // The NACM rule path itself mentions em0; assert the interface
    // instance data is absent, not merely the string.
    EXPECT_EQ(printed.find("<name>em0</name>"), std::string::npos)
        << "NACM-denied data leaked on read";

    // A denied descendant blocks deleting its parent.
    commitNacmRule(schema.context(), *session, "deny-description-delete",
        "ietf-interfaces",
        "/ietf-interfaces:interfaces/interface[name='em0']/description",
        std::nullopt, "delete");
    auto client = stelleri::client::NetconfSession::connectUnix(
        socketPath.string(), STELLERI_YANG_DIR);
    ASSERT_TRUE(client.has_value()) << client.error().message;
    stelleri::client::InterfaceEdit remove;
    remove.name = "em0";
    remove.remove = true;
    EXPECT_FALSE(client->applyInterfaceEdits({remove}).has_value())
        << "parent delete bypassed descendant NACM deny";
}

TEST_F(NetconfE2ETest, LockIsExclusiveAcrossSessions)
{
    auto first = connect();
    auto second = connect();
    ASSERT_TRUE(first);
    ASSERT_TRUE(second);

    first->rpc_or_action(rpcXml(schema.context(), "/ietf-netconf:lock/target/candidate"));

    EXPECT_THROW(second->editConfig(libnetconf::Datastore::Candidate,
                     libnetconf::EditDefaultOp::Merge,
                     libnetconf::EditTestOpt::Unknown,
                     libnetconf::EditErrorOpt::Stop,
                     interfaceEdit(schema.context())),
        std::exception);

    first->rpc_or_action(rpcXml(schema.context(), "/ietf-netconf:unlock/target/candidate"));

    EXPECT_NO_THROW(second->editConfig(libnetconf::Datastore::Candidate,
        libnetconf::EditDefaultOp::Merge,
        libnetconf::EditTestOpt::Unknown,
        libnetconf::EditErrorOpt::Stop,
        interfaceEdit(schema.context())));
}

TEST_F(NetconfE2ETest, ConfirmedCommitCanBeCancelled)
{
    auto session = connect();
    ASSERT_TRUE(session);

    session->editConfig(libnetconf::Datastore::Candidate,
        libnetconf::EditDefaultOp::Merge,
        libnetconf::EditTestOpt::Unknown,
        libnetconf::EditErrorOpt::Stop,
        interfaceEdit(schema.context()));

    session->rpc_or_action(rpcXml(schema.context(), "/ietf-netconf:commit/confirmed"));
    ASSERT_TRUE(datastore.hasPendingConfirmedCommit());

    session->rpc_or_action(rpcXml(schema.context(), "/ietf-netconf:cancel-commit"));
    EXPECT_FALSE(datastore.hasPendingConfirmedCommit());

    auto running = session->getData(libnetconf::NmdaDatastore::Running);
    EXPECT_EQ(print(running).find("em0"), std::string::npos);
}


namespace {

/// Edit payload from path/value leaves, as libyang data nodes.
std::string leafEdit(libyang::Context& ctx,
    const std::vector<std::pair<std::string, std::string>>& leaves)
{
    auto root = ctx.newPath(leaves.front().first, leaves.front().second);
    for (std::size_t i = 1; i < leaves.size(); ++i) {
        root.newPath(leaves[i].first, leaves[i].second, libyang::CreationOptions::Update);
    }
    return serialize(root.firstSibling());
}

void editAndCommit(libnetconf::client::Session& session, const std::string& edit)
{
    session.editConfig(libnetconf::Datastore::Candidate,
        libnetconf::EditDefaultOp::Merge,
        libnetconf::EditTestOpt::Unknown,
        libnetconf::EditErrorOpt::Stop,
        edit);
    session.commit();
}

} // namespace

TEST_F(NetconfE2ETest, DeleteConfigStartup)
{
    auto session = connect();
    ASSERT_TRUE(session);
    editAndCommit(*session, interfaceEdit(schema.context()));

    auto client = stelleri::client::NetconfSession::connectUnix(
        socketPath.string(), STELLERI_YANG_DIR);
    ASSERT_TRUE(client.has_value()) << client.error().message;
    ASSERT_TRUE(client->copyConfig("running", "startup").has_value());
    ASSERT_TRUE(datastore.getConfig(DatastoreType::Startup,
        "/ietf-interfaces:interfaces/interface[name='em0']").has_value());
    ASSERT_TRUE(std::filesystem::exists(startupPath));

    // A startup lock held by another session blocks the delete.
    session->rpc_or_action(rpcXml(schema.context(), "/ietf-netconf:lock/target/startup"));
    EXPECT_FALSE(client->deleteConfig("startup").has_value());
    EXPECT_TRUE(datastore.getConfig(DatastoreType::Startup,
        "/ietf-interfaces:interfaces/interface[name='em0']").has_value());
    session->rpc_or_action(rpcXml(schema.context(), "/ietf-netconf:unlock/target/startup"));

    ASSERT_TRUE(client->deleteConfig("startup").has_value());
    EXPECT_FALSE(datastore.getConfig(DatastoreType::Startup,
        "/ietf-interfaces:interfaces/interface[name='em0']").has_value());
    EXPECT_FALSE(std::filesystem::exists(startupPath));
    // Running is untouched.
    EXPECT_TRUE(datastore.getConfig(DatastoreType::Running,
        "/ietf-interfaces:interfaces/interface[name='em0']").has_value());
    auto running = session->getData(libnetconf::NmdaDatastore::Running);
    EXPECT_NE(print(running).find("em0"), std::string::npos);
}

TEST_F(NetconfE2ETest, DeleteConfigNacmDefaultDenyAll)
{
    auto session = connect();
    ASSERT_TRUE(session);
    editAndCommit(*session, interfaceEdit(schema.context()));

    auto client = stelleri::client::NetconfSession::connectUnix(
        socketPath.string(), STELLERI_YANG_DIR);
    ASSERT_TRUE(client.has_value()) << client.error().message;
    ASSERT_TRUE(client->copyConfig("running", "startup").has_value());

    // NACM configured, but no explicit permit for delete-config:
    // nacm:default-deny-all denies it even though exec-default is
    // permit.
    const std::string list = "/ietf-netconf-acm:nacm/rule-list[name='r1']";
    editAndCommit(*session, leafEdit(schema.context(), {
        {std::format("{}/group", list), "*"},
        {std::format("{}/rule[name='deny-read']/module-name", list), "ietf-interfaces"},
        {std::format("{}/rule[name='deny-read']/access-operations", list), "read"},
        {std::format("{}/rule[name='deny-read']/action", list), "deny"},
    }));

    EXPECT_FALSE(client->deleteConfig("startup").has_value());
    EXPECT_TRUE(datastore.getConfig(DatastoreType::Startup,
        "/ietf-interfaces:interfaces/interface[name='em0']").has_value());
}

TEST_F(NetconfE2ETest, DeleteConfigNacmExplicitPermit)
{
    auto session = connect();
    ASSERT_TRUE(session);
    editAndCommit(*session, interfaceEdit(schema.context()));

    auto client = stelleri::client::NetconfSession::connectUnix(
        socketPath.string(), STELLERI_YANG_DIR);
    ASSERT_TRUE(client.has_value()) << client.error().message;
    ASSERT_TRUE(client->copyConfig("running", "startup").has_value());

    // Explicit permits: exec for delete-config (default-deny-all)
    // and delete for the data being deleted.
    const std::string list = "/ietf-netconf-acm:nacm/rule-list[name='r1']";
    editAndCommit(*session, leafEdit(schema.context(), {
        {std::format("{}/group", list), "*"},
        {std::format("{}/rule[name='allow-delete-config']/module-name", list), "ietf-netconf"},
        {std::format("{}/rule[name='allow-delete-config']/rpc-name", list), "delete-config"},
        {std::format("{}/rule[name='allow-delete-config']/access-operations", list), "exec"},
        {std::format("{}/rule[name='allow-delete-config']/action", list), "permit"},
        {std::format("{}/rule[name='allow-interface-delete']/module-name", list), "*"},
        {std::format("{}/rule[name='allow-interface-delete']/access-operations", list), "delete"},
        {std::format("{}/rule[name='allow-interface-delete']/action", list), "permit"},
    }));

    ASSERT_TRUE(client->deleteConfig("startup").has_value());
    EXPECT_FALSE(datastore.getConfig(DatastoreType::Startup,
        "/ietf-interfaces:interfaces/interface[name='em0']").has_value());
}

TEST_F(NetconfE2ETest, SystemRestartShutdownRefusedWithoutSparverius)
{
    // The fixture server has no sparverius socket configured:
    // both RPCs refuse plainly and nothing is rebooted locally.
    auto client = stelleri::client::NetconfSession::connectUnix(
        socketPath.string(), STELLERI_YANG_DIR);
    ASSERT_TRUE(client.has_value()) << client.error().message;
    EXPECT_FALSE(client->systemRestart().has_value());
    EXPECT_FALSE(client->systemShutdown().has_value());
}

TEST_F(NetconfE2ETest, WirelessRpcsFailOnNonWirelessInterface)
{
    // em0 exists in configuration (so the interface-ref resolves)
    // but is not a net80211 interface and has no wpa_supplicant:
    // every stelleri-wireless RPC must reach the kernel layer and
    // fail there, not reply ok.
    auto session = connect();
    ASSERT_TRUE(session);
    editAndCommit(*session, interfaceEdit(schema.context()));

    auto wirelessRpc = [this](const std::string& name,
                           const std::optional<std::string>& extraLeaf = std::nullopt,
                           const std::optional<std::string>& extraValue = std::nullopt) {
        const std::string base = std::format("/stelleri-wireless:{}", name);
        auto rpc = schema.context().newPath(std::format("{}/interface", base), "em0");
        if (extraLeaf && extraValue) {
            rpc.newPath(std::format("{}/{}", base, *extraLeaf), *extraValue,
                libyang::CreationOptions::Update);
        }
        return serialize(rpc.firstSibling());
    };
    EXPECT_THROW(session->rpc_or_action(wirelessRpc("wireless-scan")),
        std::exception);
    EXPECT_THROW(session->rpc_or_action(wirelessRpc("wps-push-button")),
        std::exception);
    EXPECT_THROW(session->rpc_or_action(wirelessRpc("wps-pin")),
        std::exception);
    EXPECT_THROW(session->rpc_or_action(
                     wirelessRpc("dpp-bootstrap-qr-code", "uri",
                         "DPP:C:81/1;K:MDkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDIgAD;;")),
        std::exception);
}

TEST_F(NetconfE2ETest, WirelessScanNacmDefaultDenyAll)
{
    // NACM configured with exec-default permit and no permit rule
    // for wireless-scan: the RPC is default-deny-all (like
    // system-restart), so it is denied before any scan runs.
    auto session = connect();
    ASSERT_TRUE(session);
    editAndCommit(*session, interfaceEdit(schema.context()));
    commitNacmRule(schema.context(), *session, "deny-config-change",
        "ietf-netconf-notifications", std::nullopt,
        "netconf-config-change", "exec");

    EXPECT_THROW(session->rpc_or_action(rpcXml(schema.context(),
                     "/stelleri-wireless:wireless-scan/interface", "em0")),
        std::exception);
}

} // namespace

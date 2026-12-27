#include "client/Netconf.hpp"
#include "core/Datastore.hpp"
#include "core/Plugin.hpp"
#include "core/SchemaContext.hpp"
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
#include <string>
#include <thread>
#include <unistd.h>

using namespace stelleri;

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
    <fib xmlns="urn:stelleri:params:xml:ns:yang:stelleri">10</fib>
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
        : schema(STELLERI_YANG_DIR)
        , socketPath(std::filesystem::temp_directory_path()
              / ("stelleri-e2e-" + std::to_string(::getpid()) + ".sock"))
        , startupPath(std::filesystem::temp_directory_path()
              / ("stelleri-e2e-" + std::to_string(::getpid()) + ".json"))
        , operationalPath(std::filesystem::temp_directory_path()
              / ("stelleri-e2e-" + std::to_string(::getpid()) + "-operational.json"))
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

TEST_F(NetconfE2ETest, OperationalIncludesRunningConfiguration)
{
    auto session = connect();
    ASSERT_TRUE(session);

    session->editConfig(libnetconf::Datastore::Candidate,
        libnetconf::EditDefaultOp::Merge,
        libnetconf::EditTestOpt::Unknown,
        libnetconf::EditErrorOpt::Stop,
        kInterfaceEdit);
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

    auto xml = client->runningConfigXml();
    ASSERT_TRUE(xml.has_value());
    EXPECT_NE(xml->find("lab1"), std::string::npos);
    EXPECT_NE(xml->find("hello-timer"), std::string::npos);

    stelleri::client::LldpEdit iface;
    iface.interfaceName = "swp0";
    iface.interfaceEnabled = false;
    applied = client->applyLldpEdits({iface});
    ASSERT_TRUE(applied.has_value()) << applied.error().message;

    xml = client->runningConfigXml();
    ASSERT_TRUE(xml.has_value());
    EXPECT_NE(xml->find("swp0"), std::string::npos);

    // Deleting a leaf again leaves a valid tree.
    stelleri::client::LldpEdit remove;
    remove.systemName = "";
    remove.remove = true;
    applied = client->applyLldpEdits({remove});
    ASSERT_TRUE(applied.has_value()) << applied.error().message;
    xml = client->runningConfigXml();
    ASSERT_TRUE(xml.has_value());
    EXPECT_EQ(xml->find("lab1"), std::string::npos);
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

    // A second fib-root instance, removed below, proves entry-scoped delete.
    // (Creating an empty vrf-root mount point is currently rejected
    // server-side — see TODO schema-mount provisioning gap.)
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
    EXPECT_TRUE(hasLeaf("stelleri:media", "1000baseT"));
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
        kInterfaceEdit);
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

TEST_F(NetconfE2ETest, WithDefaultsModes)
{
    auto session = connect();
    ASSERT_TRUE(session);

    session->editConfig(libnetconf::Datastore::Candidate,
        libnetconf::EditDefaultOp::Merge,
        libnetconf::EditTestOpt::Unknown,
        libnetconf::EditErrorOpt::Stop,
        kInterfaceEdit);

    const std::string getConfig = R"(<get-config xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><source><candidate/></source>)";

    auto explicitReply = session->rpc_or_action(getConfig + "</get-config>");
    ASSERT_TRUE(explicitReply.has_value());
    EXPECT_EQ(print(explicitReply).find("managed"), std::string::npos);

    auto allReply = session->rpc_or_action(getConfig
        + R"(<with-defaults xmlns="urn:ietf:params:xml:ns:yang:ietf-netconf-with-defaults">report-all</with-defaults></get-config>)");
    ASSERT_TRUE(allReply.has_value());
    EXPECT_NE(print(allReply).find("managed"), std::string::npos);

    auto trimReply = session->rpc_or_action(getConfig
        + R"(<with-defaults xmlns="urn:ietf:params:xml:ns:yang:ietf-netconf-with-defaults">trim</with-defaults></get-config>)");
    ASSERT_TRUE(trimReply.has_value());
    EXPECT_EQ(print(trimReply).find("managed"), std::string::npos);
}

TEST_F(NetconfE2ETest, KillSession)
{
    auto admin = connect();
    ASSERT_TRUE(admin);
    ASSERT_EQ(server->sessionCount(), 1u);

    nc_session* victim = nc_connect_unix(socketPath.string().c_str(), retrieveContext(schema.context()));
    ASSERT_NE(victim, nullptr);
    for (int i = 0; i < 200 && server->sessionCount() < 2; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    ASSERT_EQ(server->sessionCount(), 2u);
    const auto victimId = nc_session_get_id(victim);

    EXPECT_NO_THROW(admin->rpc_or_action(
        R"(<kill-session xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><session-id>)"
        + std::to_string(victimId) + "</session-id></kill-session>"));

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

    const std::string xml = R"(<nacm xmlns="urn:ietf:params:xml:ns:yang:ietf-netconf-acm"><denied-operations>9</denied-operations></nacm>)";
    session->editData(libnetconf::NmdaDatastore::Operational, xml);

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

    nc_session* second = nc_connect_unix(socketPath.string().c_str(), retrieveContext(schema.context()));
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

TEST_F(NetconfE2ETest, SubscriptionXPathFilter)
{
    auto session = connect();
    ASSERT_TRUE(session);

    EXPECT_NO_THROW(session->rpc_or_action(
        R"(<create-subscription xmlns="urn:ietf:params:xml:ns:netconf:notification:1.0"><filter type="xpath" select="/stelleri:route-change[event='added']" xmlns:stelleri="urn:stelleri:params:xml:ns:yang:stelleri"/></create-subscription>)"));

    // An XPath that selects no notification is rejected at subscribe time.
    EXPECT_THROW(session->rpc_or_action(
        R"(<create-subscription xmlns="urn:ietf:params:xml:ns:netconf:notification:1.0"><filter type="xpath" select="/if:interfaces" xmlns:if="urn:ietf:params:xml:ns:yang:ietf-interfaces"/></create-subscription>)"),
        std::exception);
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

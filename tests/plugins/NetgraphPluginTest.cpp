#include "core/SchemaContext.hpp"
#include "core/YangUtils.hpp"
#include "plugins/NetgraphPlugin.hpp"

#include <gtest/gtest.h>
#include <libyang-cpp/DataNode.hpp>

#include <algorithm>
#include <map>
#include <set>

using namespace stelleri;

namespace {

/// In-memory graph: named nodes with hooks, plus just enough typed
/// state for the scenarios. `failConnectTo` makes connect() to that
/// node fail, for the rollback test.
struct FakeGraph {
    struct Node {
        std::string type;
        std::uint32_t id = 0;
        // hook -> (peer node, peer hook)
        std::map<std::string, std::pair<std::string, std::string>> hooks;
    };
    std::map<std::string, Node> nodes;
    std::uint32_t nextId = 100;
    std::string failConnectTo;
    kernel::NetgraphBridgeConfig bridgeConfig;
    std::vector<kernel::NetgraphVlanFilter> vlanFilters;
    std::uint32_t vlanEncap = 0;
    kernel::NetgraphEtherState ether;
    kernel::NetgraphPppConfig pppConfig;
    std::map<std::uint16_t, kernel::NetgraphPptpgreConfig> pptpSessions;
    kernel::NetgraphL2tpConfig l2tpConfig;
    std::map<std::uint16_t, kernel::NetgraphL2tpSessionConfig> l2tpSessions;
    kernel::NetgraphCiscoConfig ciscoConfig { "0.0.0.0", "0.0.0.0" };
    std::vector<kernel::NetgraphEtfFilter> etfFilters;
    bool hubPersistent = false;
    std::string eifaceAddress;
    std::vector<std::string> log;

    void addNode(const std::string& name, const std::string& type)
    {
        nodes[name] = Node { type, nextId++, {} };
    }
    void addEdge(const std::string& node, const std::string& hook,
        const std::string& peer, const std::string& peerHook)
    {
        nodes[node].hooks[hook] = { peer, peerHook };
        nodes[peer].hooks[peerHook] = { node, hook };
    }
};

class FakeSession : public NetgraphSession {
public:
    explicit FakeSession(FakeGraph& graph)
        : m_graph(graph)
    {
    }

    Result<std::vector<kernel::NetgraphNodeInfo>> listNodes() override
    {
        std::vector<kernel::NetgraphNodeInfo> result;
        for (const auto& [name, node] : m_graph.nodes)
            result.push_back({ name, node.type, node.id,
                static_cast<std::uint32_t>(node.hooks.size()) });
        // The control socket's own unnamed socket node.
        result.push_back({ "", "socket", 1, 0 });
        return result;
    }
    Result<std::vector<kernel::NetgraphTypeInfo>> listTypes() override
    {
        return std::vector<kernel::NetgraphTypeInfo> {
            { "bridge", 1 }, { "ether", 2 }, { "tee", 0 } };
    }
    Result<kernel::NetgraphHookList> listHooks(
        const kernel::NetgraphNodeInfo& node) override
    {
        kernel::NetgraphHookList result;
        result.node = node;
        auto found = m_graph.nodes.find(node.name);
        if (found == m_graph.nodes.end())
            return result;
        for (const auto& [hook, peer] : found->second.hooks) {
            auto peerNode = m_graph.nodes.find(peer.first);
            result.hooks.push_back({ hook, peer.second,
                { peer.first,
                    peerNode == m_graph.nodes.end() ? "" : peerNode->second.type,
                    peerNode == m_graph.nodes.end() ? 0 : peerNode->second.id,
                    0 } });
        }
        return result;
    }
    Result<> createNode(const std::string& name, const std::string& type,
        const std::string& creationHook) override
    {
        m_graph.log.push_back("create " + name + " " + type + " " + creationHook);
        if (m_graph.nodes.contains(name))
            return fail("name in use", 17);
        m_graph.addNode(name, type);
        return {};
    }
    Result<> shutdownNode(const std::string& name) override
    {
        m_graph.log.push_back("shutdown " + name);
        auto found = m_graph.nodes.find(name);
        if (found == m_graph.nodes.end())
            return fail("no such node", 2);
        for (const auto& [hook, peer] : found->second.hooks)
            m_graph.nodes[peer.first].hooks.erase(peer.second);
        m_graph.nodes.erase(found);
        return {};
    }
    Result<> connect(const std::string& node, const std::string& hook,
        const std::string& peerNode, const std::string& peerHook) override
    {
        m_graph.log.push_back("connect " + node + ":" + hook + " " + peerNode
            + ":" + peerHook);
        if (peerNode == m_graph.failConnectTo || node == m_graph.failConnectTo)
            return fail("connect refused by fake", 22);
        if (!m_graph.nodes.contains(node) || !m_graph.nodes.contains(peerNode))
            return fail("no such node", 2);
        if (m_graph.nodes[node].hooks.contains(hook)
            || m_graph.nodes[peerNode].hooks.contains(peerHook))
            return fail("hook in use", 17);
        m_graph.addEdge(node, hook, peerNode, peerHook);
        return {};
    }
    Result<> disconnect(const std::string& node, const std::string& hook) override
    {
        m_graph.log.push_back("disconnect " + node + ":" + hook);
        auto found = m_graph.nodes.find(node);
        if (found == m_graph.nodes.end()
            || !found->second.hooks.contains(hook))
            return fail("no such hook", 2);
        const auto peer = found->second.hooks[hook];
        found->second.hooks.erase(hook);
        m_graph.nodes[peer.first].hooks.erase(peer.second);
        return {};
    }
    Result<kernel::NetgraphEtherState> etherState(const std::string&) override
    {
        return m_graph.ether;
    }
    Result<> etherSetPromiscuous(const std::string&, bool value) override
    {
        m_graph.ether.promiscuous = value;
        return {};
    }
    Result<kernel::NetgraphBridgeConfig> bridgeGetConfig(
        const std::string&) override
    {
        return m_graph.bridgeConfig;
    }
    Result<> bridgeSetConfig(const std::string&,
        const kernel::NetgraphBridgeConfig& config) override
    {
        m_graph.bridgeConfig = config;
        return {};
    }
    Result<std::vector<kernel::NetgraphBridgeHost>> bridgeGetTable(
        const std::string&) override
    {
        return std::vector<kernel::NetgraphBridgeHost> {
            { "00:11:22:33:44:55", "link0", 3, 1 } };
    }
    Result<kernel::NetgraphBridgeLinkStats> bridgeGetLinkStats(
        const std::string&, std::uint32_t) override
    {
        kernel::NetgraphBridgeLinkStats stats;
        stats.recvPackets = 10;
        return stats;
    }
    Result<std::vector<kernel::NetgraphVlanFilter>> vlanGetTable(
        const std::string&) override
    {
        return m_graph.vlanFilters;
    }
    Result<> vlanAddFilter(const std::string&,
        const kernel::NetgraphVlanFilter& filter) override
    {
        m_graph.vlanFilters.push_back(filter);
        return {};
    }
    Result<> vlanDeleteFilter(const std::string&,
        const kernel::NetgraphVlanFilter& filter) override
    {
        std::erase(m_graph.vlanFilters, filter);
        return {};
    }
    Result<std::uint32_t> vlanGetEncap(const std::string&) override
    {
        return m_graph.vlanEncap;
    }
    Result<> vlanSetEncap(const std::string&, std::uint32_t flags) override
    {
        m_graph.vlanEncap = flags;
        return {};
    }

    Result<kernel::NetgraphEifaceState> eifaceState(const std::string&) override
    {
        return kernel::NetgraphEifaceState { "ngeth0" };
    }
    Result<> eifaceSetAddress(const std::string&, const std::string& mac) override
    {
        m_graph.eifaceAddress = mac;
        return {};
    }
    Result<kernel::NetgraphPppConfig> pppGetConfig(const std::string&) override
    {
        return m_graph.pppConfig;
    }
    Result<> pppSetConfig(const std::string&,
        const kernel::NetgraphPppConfig& config) override
    {
        m_graph.log.push_back("ppp set-config");
        m_graph.pppConfig = config;
        return {};
    }
    Result<kernel::NetgraphPppLinkStats> pppGetLinkStats(const std::string&,
        std::uint16_t link) override
    {
        kernel::NetgraphPppLinkStats stats;
        stats.xmitFrames = link == 0xffff ? 99 : link + 1;
        return stats;
    }
    Result<kernel::NetgraphPptpgreConfig> pptpgreGetConfig(const std::string&,
        std::uint16_t cid) override
    {
        auto found = m_graph.pptpSessions.find(cid);
        if (found == m_graph.pptpSessions.end())
            return fail("no such session", 2);
        return found->second;
    }
    Result<> pptpgreSetConfig(const std::string&,
        const kernel::NetgraphPptpgreConfig& config) override
    {
        m_graph.pptpSessions[config.cid] = config;
        return {};
    }
    Result<kernel::NetgraphPptpgreStats> pptpgreGetStats(
        const std::string&) override
    {
        kernel::NetgraphPptpgreStats stats;
        stats.xmitPackets = 7;
        return stats;
    }
    Result<kernel::NetgraphL2tpConfig> l2tpGetConfig(const std::string&) override
    {
        return m_graph.l2tpConfig;
    }
    Result<> l2tpSetConfig(const std::string&,
        const kernel::NetgraphL2tpConfig& config) override
    {
        m_graph.l2tpConfig = config;
        return {};
    }
    Result<kernel::NetgraphL2tpSessionConfig> l2tpGetSessionConfig(
        const std::string&, std::uint16_t sessionId) override
    {
        auto found = m_graph.l2tpSessions.find(sessionId);
        if (found == m_graph.l2tpSessions.end())
            return fail("no such session", 2);
        return found->second;
    }
    Result<> l2tpSetSessionConfig(const std::string&,
        const kernel::NetgraphL2tpSessionConfig& config) override
    {
        m_graph.l2tpSessions[config.sessionId] = config;
        return {};
    }
    Result<kernel::NetgraphL2tpStats> l2tpGetStats(const std::string&) override
    {
        kernel::NetgraphL2tpStats stats;
        stats.recvPackets = 5;
        return stats;
    }
    Result<kernel::NetgraphL2tpSessionStats> l2tpGetSessionStats(
        const std::string&, std::uint16_t) override
    {
        kernel::NetgraphL2tpSessionStats stats;
        stats.xmitPackets = 3;
        return stats;
    }
    Result<kernel::NetgraphCiscoConfig> ciscoGetConfig(const std::string&) override
    {
        return m_graph.ciscoConfig;
    }
    Result<> ciscoSetConfig(const std::string&,
        const kernel::NetgraphCiscoConfig& config) override
    {
        m_graph.ciscoConfig = config;
        return {};
    }
    Result<kernel::NetgraphCiscoStats> ciscoGetStats(const std::string&) override
    {
        return kernel::NetgraphCiscoStats { 2, 10 };
    }
    Result<> etfSetFilter(const std::string&,
        const kernel::NetgraphEtfFilter& filter) override
    {
        m_graph.etfFilters.push_back(filter);
        return {};
    }
    Result<> hubSetPersistent(const std::string&) override
    {
        m_graph.hubPersistent = true;
        return {};
    }
    Result<kernel::NetgraphAtmState> atmState(const std::string&) override
    {
        return kernel::NetgraphAtmState { "atm0", 1000, 8, 16, 4, 64 };
    }

private:
    FakeGraph& m_graph;
};

class NetgraphPluginTest : public ::testing::Test {
protected:
    NetgraphPlugin::Backend backend()
    {
        NetgraphPlugin::Backend backend;
        backend.open = [this]() -> Result<std::unique_ptr<NetgraphSession>> {
            if (unavailable)
                return fail("netgraph control socket: Protocol not supported",
                    43);
            return std::make_unique<FakeSession>(graph);
        };
        return backend;
    }

    std::optional<libyang::DataNode> build(
        const std::vector<std::pair<std::string, std::string>>& leaves)
    {
        std::optional<libyang::DataNode> root;
        for (const auto& [path, value] : leaves) {
            if (!root) {
                root = schema.context().newPath(path, value);
                if (!root)
                    return std::nullopt;
            } else if (!root->newPath(path, value,
                           libyang::CreationOptions::Update)) {
                return std::nullopt;
            }
        }
        return root;
    }

    static std::string nodePath(const std::string& name, const std::string& leaf)
    {
        return "/stelleri-netgraph:netgraph/node[name='" + name + "']/" + leaf;
    }

    SchemaContext schema { STELLERI_YANG_DIR };
    FakeGraph graph;
    bool unavailable = false;
};

} // namespace

TEST_F(NetgraphPluginTest, CreatesNodeAndConnectsHooks)
{
    graph.addNode("em0", "ether");
    NetgraphPlugin plugin(backend());
    auto candidate = build({
        { nodePath("em0", "type"), "ether" },
        { nodePath("em0", "managed"), "false" },
        { nodePath("br0", "type"), "bridge" },
        { nodePath("br0", "bridge/loop-timeout"), "30" },
        { "/stelleri-netgraph:netgraph/connection[node='br0'][hook='link0']"
          "[peer-node='em0'][peer-hook='lower']/node",
            "br0" },
    });
    ASSERT_TRUE(candidate.has_value());
    auto result = plugin.apply(candidate, std::nullopt);
    ASSERT_TRUE(result.has_value()) << result.error().message;
    EXPECT_TRUE(graph.nodes.contains("br0"));
    EXPECT_EQ(graph.nodes["br0"].hooks["link0"].first, "em0");
    EXPECT_EQ(graph.bridgeConfig.loopTimeout, 30u);
}

TEST_F(NetgraphPluginTest, ShutdownRemovedManagedNodeOnly)
{
    graph.addNode("em0", "ether");
    graph.addNode("br0", "bridge");
    graph.addEdge("br0", "link0", "em0", "lower");
    NetgraphPlugin plugin(backend());
    auto running = build({
        { nodePath("em0", "type"), "ether" },
        { nodePath("em0", "managed"), "false" },
        { nodePath("br0", "type"), "bridge" },
    });
    auto candidate = build({
        { nodePath("em0", "type"), "ether" },
        { nodePath("em0", "managed"), "false" },
    });
    ASSERT_TRUE(running.has_value() && candidate.has_value());
    auto result = plugin.apply(candidate, running);
    ASSERT_TRUE(result.has_value()) << result.error().message;
    EXPECT_FALSE(graph.nodes.contains("br0"));
    EXPECT_TRUE(graph.nodes.contains("em0"));
    EXPECT_TRUE(graph.nodes["em0"].hooks.empty());
}

TEST_F(NetgraphPluginTest, MissingUnmanagedNodeFails)
{
    NetgraphPlugin plugin(backend());
    auto candidate = build({
        { nodePath("em9", "type"), "ether" },
        { nodePath("em9", "managed"), "false" },
    });
    ASSERT_TRUE(candidate.has_value());
    auto result = plugin.apply(candidate, std::nullopt);
    ASSERT_FALSE(result.has_value());
    EXPECT_NE(result.error().message.find("unmanaged"), std::string::npos);
}

TEST_F(NetgraphPluginTest, ManagedEtherMissingFailsWithReason)
{
    NetgraphPlugin plugin(backend());
    auto candidate = build({ { nodePath("em9", "type"), "ether" } });
    ASSERT_TRUE(candidate.has_value());
    auto result = plugin.apply(candidate, std::nullopt);
    ASSERT_FALSE(result.has_value());
    EXPECT_NE(result.error().message.find("cannot be created on demand"),
        std::string::npos);
}

TEST_F(NetgraphPluginTest, NameTakenByForeignNodeFails)
{
    graph.addNode("br0", "tee");
    NetgraphPlugin plugin(backend());
    auto candidate = build({ { nodePath("br0", "type"), "bridge" } });
    ASSERT_TRUE(candidate.has_value());
    auto result = plugin.apply(candidate, std::nullopt);
    ASSERT_FALSE(result.has_value());
    EXPECT_NE(result.error().message.find("does not manage"),
        std::string::npos);
    EXPECT_EQ(graph.nodes["br0"].type, "tee");
}

TEST_F(NetgraphPluginTest, ReverseDuplicateConnectionRejected)
{
    graph.addNode("em0", "ether");
    NetgraphPlugin plugin(backend());
    auto candidate = build({
        { nodePath("em0", "type"), "ether" },
        { nodePath("em0", "managed"), "false" },
        { nodePath("br0", "type"), "bridge" },
        { "/stelleri-netgraph:netgraph/connection[node='br0'][hook='link0']"
          "[peer-node='em0'][peer-hook='lower']/node",
            "br0" },
        { "/stelleri-netgraph:netgraph/connection[node='em0'][hook='lower']"
          "[peer-node='br0'][peer-hook='link0']/node",
            "em0" },
    });
    ASSERT_TRUE(candidate.has_value());
    auto result = plugin.apply(candidate, std::nullopt);
    ASSERT_FALSE(result.has_value());
    EXPECT_NE(result.error().message.find("duplicate"), std::string::npos);
    EXPECT_FALSE(graph.nodes.contains("br0"));
}

TEST_F(NetgraphPluginTest, DisconnectsUndesiredHooksOnManagedNode)
{
    graph.addNode("em0", "ether");
    graph.addNode("em1", "ether");
    graph.addNode("br0", "bridge");
    graph.addEdge("br0", "link0", "em0", "lower");
    graph.addEdge("br0", "link1", "em1", "lower");
    NetgraphPlugin plugin(backend());
    auto candidate = build({
        { nodePath("br0", "type"), "bridge" },
        { "/stelleri-netgraph:netgraph/connection[node='br0'][hook='link0']"
          "[peer-node='em0'][peer-hook='lower']/node",
            "br0" },
    });
    ASSERT_TRUE(candidate.has_value());
    auto result = plugin.apply(candidate, std::nullopt);
    ASSERT_TRUE(result.has_value()) << result.error().message;
    EXPECT_TRUE(graph.nodes["br0"].hooks.contains("link0"));
    EXPECT_FALSE(graph.nodes["br0"].hooks.contains("link1"));
    // The unmanaged ether node's hook is freed by the disconnect.
    EXPECT_TRUE(graph.nodes["em1"].hooks.empty());
}

TEST_F(NetgraphPluginTest, RollbackOnConnectFailure)
{
    graph.addNode("em0", "ether");
    graph.failConnectTo = "em0";
    NetgraphPlugin plugin(backend());
    auto candidate = build({
        { nodePath("em0", "type"), "ether" },
        { nodePath("em0", "managed"), "false" },
        { nodePath("br0", "type"), "bridge" },
        { "/stelleri-netgraph:netgraph/connection[node='br0'][hook='link0']"
          "[peer-node='em0'][peer-hook='lower']/node",
            "br0" },
    });
    ASSERT_TRUE(candidate.has_value());
    auto result = plugin.apply(candidate, std::nullopt);
    ASSERT_FALSE(result.has_value());
    // The created bridge was shut down again by the journal.
    EXPECT_FALSE(graph.nodes.contains("br0"));
    EXPECT_TRUE(graph.nodes.contains("em0"));
}

TEST_F(NetgraphPluginTest, VlanFiltersReconciled)
{
    graph.addNode("vlan0", "vlan");
    graph.vlanFilters = { { "old", 10, 0, 0 } };
    NetgraphPlugin plugin(backend());
    auto candidate = build({
        { nodePath("vlan0", "type"), "vlan" },
        { nodePath("vlan0", "vlan/encap-from-filter"), "true" },
        { nodePath("vlan0", "vlan/filter[vid='20'][hook='v20']/pcp"), "5" },
    });
    ASSERT_TRUE(candidate.has_value());
    auto result = plugin.apply(candidate, std::nullopt);
    ASSERT_TRUE(result.has_value()) << result.error().message;
    ASSERT_EQ(graph.vlanFilters.size(), 1u);
    EXPECT_EQ(graph.vlanFilters[0].vid, 20);
    EXPECT_EQ(graph.vlanFilters[0].pcp, 5);
    EXPECT_EQ(graph.vlanEncap, 0x1u);
}

TEST_F(NetgraphPluginTest, OperationalTopologyAndConfiguredState)
{
    graph.addNode("em0", "ether");
    graph.addNode("br0", "bridge");
    graph.addEdge("br0", "link0", "em0", "lower");
    graph.ether = { "em0", 1, "00:11:22:33:44:55", true, false };
    NetgraphPlugin plugin(backend());
    auto root = build({
        { nodePath("em0", "type"), "ether" },
        { nodePath("em0", "managed"), "false" },
        { nodePath("br0", "type"), "bridge" },
        { nodePath("gone0", "type"), "tee" },
    });
    ASSERT_TRUE(root.has_value());
    auto result = plugin.provideOperational(root, schema.context());
    ASSERT_TRUE(result.has_value()) << result.error().message;

    auto container = yang::subtree(root, "/stelleri-netgraph:netgraph");
    ASSERT_TRUE(container.has_value());
    EXPECT_EQ(yang::value(*container, "available", "stelleri-netgraph"),
        std::optional<std::string>("true"));
    auto state = yang::child(*container, "state", "stelleri-netgraph");
    ASSERT_TRUE(state.has_value());
    // br0, em0 and the unnamed control socket node.
    EXPECT_EQ(yang::children(*state, "node", "stelleri-netgraph").size(), 3u);
    EXPECT_EQ(yang::children(*state, "type", "stelleri-netgraph").size(), 3u);

    auto br0 = yang::subtree(root, "/stelleri-netgraph:netgraph/node[name='br0']");
    ASSERT_TRUE(br0.has_value());
    EXPECT_EQ(yang::value(*br0, "present", "stelleri-netgraph"),
        std::optional<std::string>("true"));
    auto bridge = yang::child(*br0, "bridge", "stelleri-netgraph");
    ASSERT_TRUE(bridge.has_value());
    EXPECT_EQ(yang::children(*bridge, "host", "stelleri-netgraph").size(), 1u);
    EXPECT_EQ(
        yang::children(*bridge, "link-statistics", "stelleri-netgraph").size(),
        1u);

    auto gone = yang::subtree(root,
        "/stelleri-netgraph:netgraph/node[name='gone0']");
    ASSERT_TRUE(gone.has_value());
    EXPECT_EQ(yang::value(*gone, "present", "stelleri-netgraph"),
        std::optional<std::string>("false"));
}

TEST_F(NetgraphPluginTest, OperationalUnavailableIsStateNotFailure)
{
    unavailable = true;
    NetgraphPlugin plugin(backend());
    std::optional<libyang::DataNode> root;
    auto result = plugin.provideOperational(root, schema.context());
    ASSERT_TRUE(result.has_value()) << result.error().message;
    auto container = yang::subtree(root, "/stelleri-netgraph:netgraph");
    ASSERT_TRUE(container.has_value());
    EXPECT_EQ(yang::value(*container, "available", "stelleri-netgraph"),
        std::optional<std::string>("false"));
    EXPECT_TRUE(yang::value(*container, "error", "stelleri-netgraph")
                    .has_value());
}

TEST_F(NetgraphPluginTest, PppMultilinkConfigAppliedOnce)
{
    NetgraphPlugin plugin(backend());
    auto candidate = build({
        { nodePath("ppp0", "type"), "ppp" },
        { nodePath("ppp0", "ppp/multilink"), "true" },
        { nodePath("ppp0", "ppp/mrru"), "1524" },
        { nodePath("ppp0", "ppp/enable-ip"), "true" },
        { nodePath("ppp0", "ppp/link[index='0']/enabled"), "true" },
        { nodePath("ppp0", "ppp/link[index='0']/mru"), "1492" },
    });
    ASSERT_TRUE(candidate.has_value());
    auto result = plugin.apply(candidate, std::nullopt);
    ASSERT_TRUE(result.has_value()) << result.error().message;
    EXPECT_TRUE(graph.nodes.contains("ppp0"));
    EXPECT_TRUE(graph.pppConfig.bundle.enableMultilink);
    EXPECT_EQ(graph.pppConfig.bundle.mrru, 1524);
    EXPECT_TRUE(graph.pppConfig.links[0].enableLink);
    // Second identical commit must not re-send set-config (it would
    // reset the node); get-config merge sees no difference.
    const auto before = graph.log.size();
    result = plugin.apply(candidate, candidate);
    ASSERT_TRUE(result.has_value()) << result.error().message;
    EXPECT_EQ(std::count(graph.log.begin() + static_cast<long>(before),
                  graph.log.end(), "ppp set-config"),
        0);
}

TEST_F(NetgraphPluginTest, PptpL2tpCiscoEtfHubEifaceApplied)
{
    NetgraphPlugin plugin(backend());
    auto candidate = build({
        { nodePath("gre0", "type"), "pptpgre" },
        { nodePath("gre0", "pptpgre/session[cid='7']/enabled"), "true" },
        { nodePath("gre0", "pptpgre/session[cid='7']/peer-cid"), "9" },
        { nodePath("l2tp0", "type"), "l2tp" },
        { nodePath("l2tp0", "l2tp/tunnel-id"), "42" },
        { nodePath("l2tp0", "l2tp/peer-window"), "4" },
        { nodePath("l2tp0", "l2tp/session[session-id='3']/peer-id"), "8" },
        { nodePath("cisco0", "type"), "cisco" },
        { nodePath("cisco0", "cisco/address"), "192.0.2.1" },
        { nodePath("cisco0", "cisco/netmask"), "255.255.255.0" },
        { nodePath("etf0", "type"), "etf" },
        { nodePath("etf0", "etf/filter[ethertype='34947']/hook"), "pppoe" },
        { nodePath("hub0", "type"), "hub" },
        { nodePath("hub0", "hub/persistent"), "true" },
        { nodePath("ei0", "type"), "eiface" },
        { nodePath("ei0", "eiface/ethernet-address"), "00:11:22:33:44:55" },
        { nodePath("echo0", "type"), "echo" },
        { nodePath("fr0", "type"), "frame_relay" },
    });
    ASSERT_TRUE(candidate.has_value());
    auto result = plugin.apply(candidate, std::nullopt);
    ASSERT_TRUE(result.has_value()) << result.error().message;
    EXPECT_EQ(graph.pptpSessions[7].peerCid, 9);
    EXPECT_TRUE(graph.pptpSessions[7].enabled);
    EXPECT_EQ(graph.l2tpConfig.tunnelId, 42);
    EXPECT_EQ(graph.l2tpSessions[3].peerId, 8);
    EXPECT_EQ(graph.ciscoConfig.address, "192.0.2.1");
    ASSERT_EQ(graph.etfFilters.size(), 1u);
    EXPECT_EQ(graph.etfFilters[0].ethertype, 34947);
    EXPECT_TRUE(graph.hubPersistent);
    EXPECT_EQ(graph.eifaceAddress, "00:11:22:33:44:55");
    EXPECT_TRUE(graph.nodes.contains("echo0"));
    EXPECT_TRUE(graph.nodes.contains("fr0"));
}

TEST_F(NetgraphPluginTest, EtfFilterRemovalRecreatesManagedNode)
{
    graph.addNode("etf0", "etf");
    graph.etfFilters = { { "pppoe", 34947 } };
    NetgraphPlugin plugin(backend());
    auto running = build({
        { nodePath("etf0", "type"), "etf" },
        { nodePath("etf0", "etf/filter[ethertype='34947']/hook"), "pppoe" },
    });
    auto candidate = build({ { nodePath("etf0", "type"), "etf" } });
    ASSERT_TRUE(running.has_value() && candidate.has_value());
    auto result = plugin.apply(candidate, running);
    ASSERT_TRUE(result.has_value()) << result.error().message;
    // Shutdown + recreate is the only kernel way to clear a filter.
    EXPECT_TRUE(std::find(graph.log.begin(), graph.log.end(),
                    "shutdown etf0")
        != graph.log.end());
    EXPECT_TRUE(graph.nodes.contains("etf0"));
}

TEST_F(NetgraphPluginTest, AtmManagedMissingFails)
{
    NetgraphPlugin plugin(backend());
    auto candidate = build({ { nodePath("atm0", "type"), "atm" } });
    ASSERT_TRUE(candidate.has_value());
    auto result = plugin.apply(candidate, std::nullopt);
    ASSERT_FALSE(result.has_value());
    EXPECT_NE(result.error().message.find("cannot be created on demand"),
        std::string::npos);
}

TEST_F(NetgraphPluginTest, OperationalTypedStateForNewTypes)
{
    graph.addNode("ppp0", "ppp");
    graph.addNode("atm0", "atm");
    NetgraphPlugin plugin(backend());
    auto root = build({
        { nodePath("ppp0", "type"), "ppp" },
        { nodePath("ppp0", "ppp/link[index='0']/enabled"), "true" },
        { nodePath("atm0", "type"), "atm" },
        { nodePath("atm0", "managed"), "false" },
    });
    ASSERT_TRUE(root.has_value());
    auto result = plugin.provideOperational(root, schema.context());
    ASSERT_TRUE(result.has_value()) << result.error().message;
    auto ppp = yang::subtree(root,
        "/stelleri-netgraph:netgraph/node[name='ppp0']/ppp");
    ASSERT_TRUE(ppp.has_value());
    auto bundle = yang::child(*ppp, "bundle-statistics", "stelleri-netgraph");
    ASSERT_TRUE(bundle.has_value());
    EXPECT_EQ(yang::value(*bundle, "xmit-frames", "stelleri-netgraph"),
        std::optional<std::string>("99"));
    auto atm = yang::subtree(root,
        "/stelleri-netgraph:netgraph/node[name='atm0']/atm");
    ASSERT_TRUE(atm.has_value());
    EXPECT_EQ(yang::value(*atm, "interface-name", "stelleri-netgraph"),
        std::optional<std::string>("atm0"));
    EXPECT_EQ(yang::value(*atm, "max-vccs", "stelleri-netgraph"),
        std::optional<std::string>("64"));
}

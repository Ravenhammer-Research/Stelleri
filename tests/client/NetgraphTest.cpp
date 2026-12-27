#include "client/Netconf.hpp"
#include "core/SchemaContext.hpp"

#include <gtest/gtest.h>

using namespace stelleri;

TEST(NetgraphClient, NodeEditExpandsToLeafEdits)
{
    client::NetgraphEdit edit;
    edit.name = "br0";
    edit.type = "bridge";
    edit.managed = true;
    edit.bridgeLoopTimeout = 30;
    edit.bridgePersistent = true;
    auto leaves = client::netgraphLeafEdits({ edit });
    ASSERT_TRUE(leaves.has_value()) << leaves.error().message;
    ASSERT_EQ(leaves->size(), 4u);
    EXPECT_EQ((*leaves)[0].path,
        "/stelleri-netgraph:netgraph/node[name='br0']/type");
    EXPECT_EQ((*leaves)[0].value, std::optional<std::string>("bridge"));
    EXPECT_EQ((*leaves)[2].path,
        "/stelleri-netgraph:netgraph/node[name='br0']/bridge/loop-timeout");
    EXPECT_EQ((*leaves)[2].value, std::optional<std::string>("30"));
}

TEST(NetgraphClient, ConnectionAndRemoveEdits)
{
    client::NetgraphEdit connect;
    connect.name = "br0";
    connect.hook = "link0";
    connect.peerNode = "em0";
    connect.peerHook = "lower";
    client::NetgraphEdit shutdown;
    shutdown.name = "old0";
    shutdown.remove = true;
    auto leaves = client::netgraphLeafEdits({ connect, shutdown });
    ASSERT_TRUE(leaves.has_value()) << leaves.error().message;
    ASSERT_EQ(leaves->size(), 2u);
    EXPECT_EQ((*leaves)[0].path,
        "/stelleri-netgraph:netgraph/connection[node='br0'][hook='link0']"
        "[peer-node='em0'][peer-hook='lower']");
    EXPECT_EQ((*leaves)[0].operation, "merge");
    EXPECT_EQ((*leaves)[1].path,
        "/stelleri-netgraph:netgraph/node[name='old0']");
    EXPECT_EQ((*leaves)[1].operation, "delete");
}

TEST(NetgraphClient, TypedListEdits)
{
    client::NetgraphEdit edit;
    edit.name = "vlan0";
    edit.type = "vlan";
    edit.vlanFilters.push_back({ 20, "v20", 5, 0, false });
    edit.bpfPrograms.push_back({ "in", "out", std::nullopt,
        { { 0, 6, 0, 0, 0 } }, false });
    edit.pppoeSessions.push_back({ "sess0", "client", "isp", false });
    auto leaves = client::netgraphLeafEdits({ edit });
    ASSERT_TRUE(leaves.has_value()) << leaves.error().message;
    bool sawFilter = false;
    bool sawInstruction = false;
    bool sawSession = false;
    for (const auto& leaf : *leaves) {
        sawFilter = sawFilter
            || leaf.path.find("vlan/filter[vid='20'][hook='v20']/pcp")
                != std::string::npos;
        sawInstruction = sawInstruction
            || leaf.path.find("bpf/program[hook='in']/instruction[index='0']"
                              "/code")
                != std::string::npos;
        sawSession = sawSession
            || leaf.path.find("pppoe/session[hook='sess0']/role")
                != std::string::npos;
    }
    EXPECT_TRUE(sawFilter);
    EXPECT_TRUE(sawInstruction);
    EXPECT_TRUE(sawSession);
}

TEST(NetgraphClient, InvalidNamesRejected)
{
    client::NetgraphEdit edit;
    edit.name = "bad.name";
    edit.type = "bridge";
    EXPECT_FALSE(client::netgraphLeafEdits({ edit }).has_value());
}

TEST(NetgraphClient, BatchForestBuildsNetgraphTree)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    client::EditBatch batch;
    client::NetgraphEdit node;
    node.name = "br0";
    node.type = "bridge";
    node.bridgeLoopTimeout = 30;
    batch.netgraph.push_back(node);
    client::NetgraphEdit connect;
    connect.name = "br0";
    connect.hook = "link0";
    connect.peerNode = "em0";
    connect.peerHook = "lower";
    batch.netgraph.push_back(connect);
    EXPECT_FALSE(batch.empty());
    auto forest = client::buildEditBatchForest(schema.context(), batch);
    ASSERT_TRUE(forest.has_value()) << forest.error().message;
    ASSERT_EQ(forest->size(), 1u);
    EXPECT_EQ((*forest)[0].schema().name(), "netgraph");
}

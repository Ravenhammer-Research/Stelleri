#include "kernel/Netgraph.hpp"

#include <gtest/gtest.h>

#include <cstring>

using namespace stelleri::kernel;

namespace {

// The binary layouts below are ng_message.h's; the tests build
// payloads byte by byte so a layout change in the wrapper is caught
// against the documented struct sizes (NG_NODESIZ/NG_TYPESIZ/
// NG_HOOKSIZ are all 32).
void putFixed(std::vector<std::uint8_t>& bytes, std::size_t offset,
    const std::string& value)
{
    std::memcpy(bytes.data() + offset, value.data(), value.size());
}

void putU32(std::vector<std::uint8_t>& bytes, std::size_t offset,
    std::uint32_t value)
{
    std::memcpy(bytes.data() + offset, &value, sizeof(value));
}

std::string fixedAt(const std::vector<std::uint8_t>& bytes, std::size_t offset)
{
    return std::string(reinterpret_cast<const char*>(bytes.data() + offset));
}

} // namespace

TEST(NetgraphNames, Validity)
{
    EXPECT_TRUE(validNetgraphName("em0"));
    EXPECT_TRUE(validNetgraphName("br0"));
    EXPECT_TRUE(validNetgraphHook("link0"));
    // A ksocket hook is <family>/<type>/<proto>.
    EXPECT_TRUE(validNetgraphHook("2/2/17"));
    EXPECT_TRUE(validNetgraphType("one2many"));
    EXPECT_FALSE(validNetgraphName(""));
    EXPECT_FALSE(validNetgraphName("has.dot"));
    EXPECT_FALSE(validNetgraphName("has:colon"));
    EXPECT_FALSE(validNetgraphHook("has space"));
    EXPECT_FALSE(validNetgraphName(std::string(32, 'x')));
    EXPECT_TRUE(validNetgraphName(std::string(31, 'x')));
}

TEST(NetgraphNames, Paths)
{
    EXPECT_EQ(netgraphNodePath("em0"), "em0:");
    EXPECT_EQ(netgraphIdPath(42), "[42]:");
}

TEST(NetgraphNames, CreationHooksAndCreatable)
{
    EXPECT_EQ(netgraphCreationHook("bridge"), std::optional<std::string>("link0"));
    EXPECT_EQ(netgraphCreationHook("iface"), std::optional<std::string>("inet"));
    EXPECT_EQ(netgraphCreationHook("vlan"),
        std::optional<std::string>("downstream"));
    EXPECT_EQ(netgraphCreationHook("pppoe"),
        std::optional<std::string>("ethernet"));
    EXPECT_EQ(netgraphCreationHook("tee"), std::optional<std::string>("left"));
    EXPECT_EQ(netgraphCreationHook("one2many"),
        std::optional<std::string>("one"));
    EXPECT_EQ(netgraphCreationHook("bpf"), std::optional<std::string>("hook"));
    EXPECT_EQ(netgraphCreationHook("echo"), std::optional<std::string>("hook"));
    EXPECT_FALSE(netgraphCreationHook("ether").has_value());
    EXPECT_FALSE(netgraphCreationHook("socket").has_value());
    EXPECT_FALSE(netgraphCreationHook("ksocket").has_value());
    EXPECT_FALSE(netgraphCreationHook("no-such-type").has_value());
    EXPECT_FALSE(netgraphCreatable("ether"));
    EXPECT_FALSE(netgraphCreatable("socket"));
    EXPECT_TRUE(netgraphCreatable("bridge"));
    EXPECT_TRUE(netgraphCreatable("ksocket"));
}

TEST(NetgraphEncode, MkpeerConnectRmhookName)
{
    // struct ngm_mkpeer { char type[32]; char ourhook[32];
    // char peerhook[32]; }
    auto mkpeer = encodeNetgraphMkpeer("bridge", "tmp", "link0");
    ASSERT_EQ(mkpeer.size(), 96u);
    EXPECT_EQ(fixedAt(mkpeer, 0), "bridge");
    EXPECT_EQ(fixedAt(mkpeer, 32), "tmp");
    EXPECT_EQ(fixedAt(mkpeer, 64), "link0");

    // struct ngm_connect { char path[512]; char ourhook[32];
    // char peerhook[32]; }
    auto connect = encodeNetgraphConnect("em0:", "link0", "lower");
    ASSERT_EQ(connect.size(), 576u);
    EXPECT_EQ(fixedAt(connect, 0), "em0:");
    EXPECT_EQ(fixedAt(connect, 512), "link0");
    EXPECT_EQ(fixedAt(connect, 544), "lower");

    auto rmhook = encodeNetgraphRmhook("link0");
    ASSERT_EQ(rmhook.size(), 32u);
    EXPECT_EQ(fixedAt(rmhook, 0), "link0");

    auto name = encodeNetgraphName("br0");
    ASSERT_EQ(name.size(), 32u);
    EXPECT_EQ(fixedAt(name, 0), "br0");
}

TEST(NetgraphParse, NodeList)
{
    // struct namelist { uint32_t numnames; struct nodeinfo[]; }
    // struct nodeinfo { char name[32]; char type[32]; ng_ID_t id;
    // uint32_t hooks; }
    std::vector<std::uint8_t> payload(4 + 2 * 72, 0);
    putU32(payload, 0, 2);
    putFixed(payload, 4, "em0");
    putFixed(payload, 36, "ether");
    putU32(payload, 68, 7);
    putU32(payload, 72, 2);
    putFixed(payload, 76 + 32, "socket"); // unnamed node
    putU32(payload, 76 + 64, 9);
    putU32(payload, 76 + 68, 1);

    auto nodes = parseNetgraphNodeList(payload);
    ASSERT_TRUE(nodes.has_value()) << nodes.error().message;
    ASSERT_EQ(nodes->size(), 2u);
    EXPECT_EQ((*nodes)[0].name, "em0");
    EXPECT_EQ((*nodes)[0].type, "ether");
    EXPECT_EQ((*nodes)[0].id, 7u);
    EXPECT_EQ((*nodes)[0].hooks, 2u);
    EXPECT_EQ((*nodes)[1].name, "");
    EXPECT_EQ((*nodes)[1].type, "socket");
    EXPECT_EQ((*nodes)[1].id, 9u);

    payload.resize(40);
    EXPECT_FALSE(parseNetgraphNodeList(payload).has_value());
    EXPECT_FALSE(parseNetgraphNodeList({}).has_value());
}

TEST(NetgraphParse, HookList)
{
    // struct hooklist { struct nodeinfo; struct linkinfo[]; }
    // struct linkinfo { char ourhook[32]; char peerhook[32];
    // struct nodeinfo; }
    std::vector<std::uint8_t> payload(72 + 136, 0);
    putFixed(payload, 0, "br0");
    putFixed(payload, 32, "bridge");
    putU32(payload, 64, 11);
    putU32(payload, 68, 1);
    putFixed(payload, 72, "link0");
    putFixed(payload, 104, "lower");
    putFixed(payload, 136, "em0");
    putFixed(payload, 168, "ether");
    putU32(payload, 200, 7);
    putU32(payload, 204, 2);

    auto hooks = parseNetgraphHookList(payload);
    ASSERT_TRUE(hooks.has_value()) << hooks.error().message;
    EXPECT_EQ(hooks->node.name, "br0");
    ASSERT_EQ(hooks->hooks.size(), 1u);
    EXPECT_EQ(hooks->hooks[0].hook, "link0");
    EXPECT_EQ(hooks->hooks[0].peerHook, "lower");
    EXPECT_EQ(hooks->hooks[0].peer.name, "em0");
    EXPECT_EQ(hooks->hooks[0].peer.id, 7u);

    payload.resize(100);
    EXPECT_FALSE(parseNetgraphHookList(payload).has_value());
}

TEST(NetgraphParse, TypeList)
{
    // struct typelist { uint32_t numtypes; struct typeinfo[]; }
    // struct typeinfo { char typename[32]; uint32_t numhooks; }
    std::vector<std::uint8_t> payload(4 + 2 * 36, 0);
    putU32(payload, 0, 2);
    putFixed(payload, 4, "bridge");
    putU32(payload, 36, 3);
    putFixed(payload, 40, "tee");
    putU32(payload, 72, 4);

    auto types = parseNetgraphTypeList(payload);
    ASSERT_TRUE(types.has_value()) << types.error().message;
    ASSERT_EQ(types->size(), 2u);
    EXPECT_EQ((*types)[0].name, "bridge");
    EXPECT_EQ((*types)[0].hooks, 3u);
    EXPECT_EQ((*types)[1].name, "tee");

    payload.resize(20);
    EXPECT_FALSE(parseNetgraphTypeList(payload).has_value());
}

TEST(NetgraphMac, ParseAndFormat)
{
    auto mac = parseMacAddress("00:11:22:33:44:55");
    ASSERT_TRUE(mac.has_value());
    EXPECT_EQ(formatMacAddress(*mac), "00:11:22:33:44:55");
    EXPECT_FALSE(parseMacAddress("00:11:22:33:44").has_value());
    EXPECT_FALSE(parseMacAddress("zz:11:22:33:44:55").has_value());
    EXPECT_FALSE(parseMacAddress("00:11:22:33:44:55:66").has_value());
}

TEST(NetgraphSockaddr, Ipv4AndIpv6RoundTrip)
{
    auto v4 = encodeNetgraphSockaddr({ "192.0.2.1", 51820 });
    ASSERT_TRUE(v4.has_value()) << v4.error().message;
    auto decoded4 = decodeNetgraphSockaddr(*v4);
    ASSERT_TRUE(decoded4.has_value()) << decoded4.error().message;
    EXPECT_EQ(decoded4->address, "192.0.2.1");
    EXPECT_EQ(decoded4->port, 51820);

    auto v6 = encodeNetgraphSockaddr({ "2001:db8::1", 53 });
    ASSERT_TRUE(v6.has_value()) << v6.error().message;
    auto decoded6 = decodeNetgraphSockaddr(*v6);
    ASSERT_TRUE(decoded6.has_value()) << decoded6.error().message;
    EXPECT_EQ(decoded6->address, "2001:db8::1");
    EXPECT_EQ(decoded6->port, 53);

    EXPECT_FALSE(encodeNetgraphSockaddr({ "example.com", 53 }).has_value());
    EXPECT_FALSE(decodeNetgraphSockaddr({}).has_value());
}

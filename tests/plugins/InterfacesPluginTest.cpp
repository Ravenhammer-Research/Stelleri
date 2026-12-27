#include "core/SchemaContext.hpp"
#include "core/YangUtils.hpp"
#include "plugins/InterfacesPlugin.hpp"
#include "plugins/LocalYang.hpp"

#include <gtest/gtest.h>
#include <libyang-cpp/Context.hpp>
#include <libyang-cpp/Enum.hpp>

#include <algorithm>
#include <optional>
#include <utility>
#include <vector>

using namespace stelleri;

namespace {

std::optional<libyang::DataNode> build(SchemaContext& schema,
    const std::vector<std::pair<std::string, std::string>>& leaves)
{
    std::optional<libyang::DataNode> root;
    for (const auto& [path, value] : leaves) {
        if (!root) {
            root = schema.context().newPath(path, value);
            if (!root) {
                return std::nullopt;
            }
        } else if (!root->newPath(path, value, libyang::CreationOptions::Update)) {
            return std::nullopt;
        }
    }
    return root;
}

} // namespace

TEST(InterfacesConfig, ParsesMediaAndCapabilities)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    auto parsed = build(schema, {
        {"/ietf-interfaces:interfaces/interface[name='lo0']/type",
            "iana-if-type:softwareLoopback"},
        {"/ietf-interfaces:interfaces/interface[name='lo0']/stelleri-interfaces:media",
            "autoselect"},
        {"/ietf-interfaces:interfaces/interface[name='lo0']/stelleri-interfaces:media-options",
            "full-duplex"},
        {"/ietf-interfaces:interfaces/interface[name='lo0']/stelleri-interfaces:capabilities",
            "rxcsum"},
    });
    ASSERT_TRUE(parsed.has_value());
    ASSERT_TRUE(parsed->newPath(
        "/ietf-interfaces:interfaces/interface[name='lo0']/stelleri-interfaces:capabilities",
        "-tso4"));

    auto iface = parsed->findPath("/ietf-interfaces:interfaces/interface[name='lo0']");
    ASSERT_TRUE(iface.has_value());
    EXPECT_EQ(localyang::value(*iface, "media"), "autoselect");
    const auto options = localyang::values(*iface, "media-options");
    ASSERT_EQ(options.size(), 1u);
    EXPECT_EQ(options[0], "full-duplex");
    auto capabilities = localyang::values(*iface, "capabilities");
    ASSERT_EQ(capabilities.size(), 2u);
    std::sort(capabilities.begin(), capabilities.end());
    EXPECT_EQ(capabilities[0], "-tso4");
    EXPECT_EQ(capabilities[1], "rxcsum");
}

TEST(InterfacesOperational, AddsKernelState)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    auto parsed = build(schema, {
        {"/ietf-interfaces:interfaces/interface[name='lo0']/type",
            "iana-if-type:softwareLoopback"},
    });
    ASSERT_TRUE(parsed.has_value());

    std::optional<libyang::DataNode> root = parsed;
    InterfacesPlugin plugin;
    auto res = plugin.provideOperational(root, schema.context());
    ASSERT_TRUE(res.has_value()) << res.error().message;

    auto iface = root->findPath("/ietf-interfaces:interfaces/interface[name='lo0']");
    ASSERT_TRUE(iface.has_value());
    EXPECT_TRUE(yang::child(*iface, "admin-status", "ietf-interfaces").has_value());
    EXPECT_TRUE(yang::child(*iface, "oper-status", "ietf-interfaces").has_value());
    EXPECT_TRUE(yang::child(*iface, "if-index", "ietf-interfaces").has_value());
    ASSERT_TRUE(yang::child(*iface, "statistics", "ietf-interfaces").has_value());
    EXPECT_TRUE(iface->findPath("ietf-interfaces:statistics/discontinuity-time").has_value());
    EXPECT_TRUE(iface->findPath("ietf-interfaces:statistics/in-octets").has_value());
    // No generic FreeBSD broadcast counter exists (if_data, ifmib,
    // IFCOUNTER_* and netlink stats all fold broadcast into the
    // multicast counters), so both leaves stay absent.
    EXPECT_FALSE(iface->findPath("ietf-interfaces:statistics/in-broadcast-pkts").has_value());
    EXPECT_FALSE(iface->findPath("ietf-interfaces:statistics/out-broadcast-pkts").has_value());
}

TEST(InterfacesApply, RejectsUnsupportedConfig)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    InterfacesPlugin plugin;
    auto apply = [&](const std::vector<std::pair<std::string, std::string>>& leaves) {
        auto tree = build(schema, leaves);
        EXPECT_TRUE(tree.has_value());
        return plugin.apply(tree, std::nullopt);
    };
    const std::string base = "/ietf-interfaces:interfaces/interface[name='lo0']";
    EXPECT_FALSE(apply({{base + "/type", "iana-if-type:softwareLoopback"},
        {base + "/link-up-down-trap-enable", "true"}}).has_value());
    EXPECT_FALSE(apply({{base + "/type", "iana-if-type:softwareLoopback"},
        {base + "/ietf-ip:ipv4/enabled", "false"}}).has_value());
    EXPECT_FALSE(apply({{base + "/type", "iana-if-type:softwareLoopback"},
        {base + "/ietf-ip:ipv4/forwarding", "true"}}).has_value());
    EXPECT_FALSE(apply({{base + "/type", "iana-if-type:softwareLoopback"},
        {base + "/ietf-ip:ipv6/dup-addr-detect-transmits", "3"}}).has_value());
    EXPECT_FALSE(apply({{base + "/type", "iana-if-type:softwareLoopback"},
        {base + "/ietf-ip:ipv6/autoconf/create-temporary-addresses", "true"}}).has_value());
    // Type/clone-type conflict and unknown clone driver.
    EXPECT_FALSE(apply({{base + "/type", "iana-if-type:ethernetCsmacd"},
        {base + "/stelleri-interfaces:clone-type", "bridge"}}).has_value());
    EXPECT_FALSE(apply({{"/ietf-interfaces:interfaces/interface[name='nosuch0']/type",
            "iana-if-type:other"},
        {"/ietf-interfaces:interfaces/interface[name='nosuch0']/stelleri-interfaces:clone-type",
            "nosuch"}}).has_value());
}

TEST(InterfacesConfig, ParsesPerTypeParameters)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    const std::string bridge =
        "/ietf-interfaces:interfaces/interface[name='bridge0']";
    auto parsed = build(schema, {
        {bridge + "/type", "iana-if-type:bridge"},
        {bridge + "/stelleri-interfaces:clone-type", "bridge"},
        {bridge + "/stelleri-interfaces:bridge/maxaddr", "4000"},
        {bridge + "/stelleri-interfaces:bridge/protocol", "rstp"},
        {bridge + "/stelleri-interfaces:bridge/vlanfilter", "true"},
        {bridge + "/stelleri-interfaces:bridge/member[name='epair0a']/untagged",
            "10"},
        {bridge + "/stelleri-interfaces:bridge/member[name='epair0a']/learn",
            "false"},
        {"/ietf-interfaces:interfaces/interface[name='lagg0']/type",
            "iana-if-type:ieee8023adLag"},
        {"/ietf-interfaces:interfaces/interface[name='lagg0']"
         "/stelleri-interfaces:lagg-protocol", "lacp"},
        {"/ietf-interfaces:interfaces/interface[name='lagg0']"
         "/stelleri-interfaces:lagg/hash", "l2"},
        {"/ietf-interfaces:interfaces/interface[name='vxlan0']/type",
            "stelleri-if-type:vxlan"},
        {"/ietf-interfaces:interfaces/interface[name='vxlan0']"
         "/stelleri-interfaces:vxlan/vni", "100"},
        {"/ietf-interfaces:interfaces/interface[name='em0']/type",
            "iana-if-type:ethernetCsmacd"},
        {"/ietf-interfaces:interfaces/interface[name='em0']"
         "/stelleri-interfaces:carp[vhid='1']/advskew", "100"},
        {"/ietf-interfaces:interfaces/interface[name='em0']"
         "/ietf-ip:ipv4/address[ip='192.0.2.1']/prefix-length", "24"},
        {"/ietf-interfaces:interfaces/interface[name='em0']"
         "/ietf-ip:ipv4/address[ip='192.0.2.1']"
         "/stelleri-interfaces:vhid", "1"},
    });
    ASSERT_TRUE(parsed.has_value());
    auto iface = parsed->findPath(bridge);
    ASSERT_TRUE(iface.has_value());
    auto bridgeNode = localyang::child(*iface, "bridge");
    ASSERT_TRUE(bridgeNode.has_value());
    EXPECT_EQ(localyang::u32(*bridgeNode, "maxaddr"), 4000u);
    EXPECT_EQ(localyang::value(*bridgeNode, "protocol"), "rstp");
}

TEST(InterfacesApply, RejectsWrongTypeParameters)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    InterfacesPlugin plugin;
    auto apply = [&](const std::vector<std::pair<std::string, std::string>>& leaves) {
        auto tree = build(schema, leaves);
        EXPECT_TRUE(tree.has_value());
        return plugin.apply(tree, std::nullopt);
    };
    const std::string lo = "/ietf-interfaces:interfaces/interface[name='lo0']";
    // Parameter containers on the wrong driver are rejected.
    EXPECT_FALSE(apply({{lo + "/type", "iana-if-type:softwareLoopback"},
        {lo + "/stelleri-interfaces:bridge/maxaddr", "10"}}).has_value());
    EXPECT_FALSE(apply({{lo + "/type", "iana-if-type:softwareLoopback"},
        {lo + "/stelleri-interfaces:vxlan/vni", "1"}}).has_value());
    EXPECT_FALSE(apply({{lo + "/type", "iana-if-type:softwareLoopback"},
        {lo + "/stelleri-interfaces:lagg-protocol", "lacp"}}).has_value());
    EXPECT_FALSE(apply({{lo + "/type", "iana-if-type:softwareLoopback"},
        {lo + "/stelleri-interfaces:tunnel-source", "192.0.2.1"},
        {lo + "/stelleri-interfaces:tunnel-destination", "192.0.2.2"}})
        .has_value());
    // bind-tunnel-ni-name (tunnelfib) is gif/gre/vxlan/wg only.
    EXPECT_FALSE(apply({{lo + "/type", "iana-if-type:softwareLoopback"},
        {lo + "/stelleri-interfaces:bind-tunnel-ni-name", "red"}})
        .has_value());
    // carp and wlan are not clone types here.
    EXPECT_FALSE(apply(
        {{"/ietf-interfaces:interfaces/interface[name='carp0']/type",
             "iana-if-type:other"},
         {"/ietf-interfaces:interfaces/interface[name='carp0']"
          "/stelleri-interfaces:clone-type", "carp"}}).has_value());
    EXPECT_FALSE(apply(
        {{"/ietf-interfaces:interfaces/interface[name='wlan0']/type",
             "iana-if-type:ieee80211"},
         {"/ietf-interfaces:interfaces/interface[name='wlan0']"
          "/stelleri-interfaces:clone-type", "wlan"}}).has_value());
}

TEST(InterfacesConfig, ParsesBindTunnelNiName)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    const std::string ni =
        "/ietf-network-instance:network-instances/network-instance[name='red']";
    const std::string gif =
        "/ietf-interfaces:interfaces/interface[name='gif0']";
    auto parsed = build(schema, {
        {ni + "/stelleri-network-instance:fib", "3"},
        {gif + "/type", "stelleri-if-type:gif"},
        {gif + "/stelleri-interfaces:clone-type", "gif"},
        {gif + "/stelleri-interfaces:bind-tunnel-ni-name", "red"},
    });
    ASSERT_TRUE(parsed.has_value());
    auto iface = parsed->findPath(gif);
    ASSERT_TRUE(iface.has_value());
    EXPECT_EQ(localyang::value(*iface, "bind-tunnel-ni-name"), "red");
    // The numeric tunnel-fib leaf is operational only now.
    EXPECT_FALSE(localyang::value(*iface, "tunnel-fib").has_value());
}

TEST(InterfacesConfig, ParsesGeneveAndAddressOptions)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    const std::string base =
        "/ietf-interfaces:interfaces/interface[name='geneve0']";
    auto parsed = build(schema, {
        {base + "/type", "stelleri-if-type:geneve"},
        {base + "/stelleri-interfaces:clone-type", "geneve"},
        {base + "/stelleri-interfaces:geneve/mode", "l3"},
        {base + "/stelleri-interfaces:geneve/vni", "100"},
        {base + "/stelleri-interfaces:geneve/local", "192.0.2.1"},
        {base + "/stelleri-interfaces:geneve/remote", "192.0.2.2"},
        {base + "/stelleri-interfaces:geneve/df", "inherit"},
        {base + "/stelleri-interfaces:geneve/ttl-inherit", "true"},
        {base + "/stelleri-interfaces:geneve/learn", "false"},
        {base + "/stelleri-interfaces:promisc", "true"},
        {base + "/stelleri-interfaces:media-instance", "2"},
        {base + "/ietf-ip:ipv6/address[ip='2001:db8::']/prefix-length",
            "64"},
        {base + "/ietf-ip:ipv6/address[ip='2001:db8::']"
                "/stelleri-interfaces:anycast", "true"},
        {base + "/ietf-ip:ipv6/address[ip='2001:db8::']"
                "/stelleri-interfaces:prefer-source", "true"},
        {base + "/ietf-ip:ipv6/address[ip='2001:db8::']"
                "/stelleri-interfaces:eui64", "true"},
    });
    ASSERT_TRUE(parsed.has_value());
    auto iface = parsed->findPath(
        "/ietf-interfaces:interfaces/interface[name='geneve0']");
    ASSERT_TRUE(iface.has_value());
    auto geneve = localyang::child(*iface, "geneve");
    ASSERT_TRUE(geneve.has_value());
    EXPECT_EQ(localyang::value(*geneve, "mode"), "l3");
    EXPECT_EQ(localyang::u32(*geneve, "vni"), 100u);
    EXPECT_EQ(localyang::value(*geneve, "df"), "inherit");
    EXPECT_EQ(localyang::boolean(*iface, "promisc"), true);
    EXPECT_EQ(localyang::u32(*iface, "media-instance"), 2u);
}

TEST(InterfacesApply, RejectsGeneveContainerOnWrongDriver)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    InterfacesPlugin plugin;
    const std::string base = "/ietf-interfaces:interfaces/interface[name='lo0']";
    auto tree = build(schema, {
        {base + "/type", "iana-if-type:softwareLoopback"},
        {base + "/stelleri-interfaces:geneve/vni", "100"},
    });
    ASSERT_TRUE(tree.has_value());
    EXPECT_FALSE(plugin.apply(tree, std::nullopt).has_value());
}

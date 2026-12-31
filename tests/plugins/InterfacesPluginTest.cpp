#include "SchemaMountSupport.hpp"
#include "core/SchemaContext.hpp"
#include "core/YangUtils.hpp"
#include "plugins/InterfacesPlugin.hpp"
#include "kernel/Interface.hpp"
#include "plugins/LocalYang.hpp"

#include <gtest/gtest.h>
#include <libyang-cpp/Context.hpp>
#include <libyang-cpp/Enum.hpp>

#include <algorithm>
#include <optional>
#include <utility>
#include <format>
#include <vector>

using namespace stelleri;

namespace {

std::optional<libyang::DataNode> build(SchemaContext& schema,
    const std::vector<std::pair<std::string, std::string>>& leaves)
{
    // Mounted leaves build under provisioned schema-mount
    // operational data; there is no inline fallback schema.
    test::MountedScope scope(schema);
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
    // ietf-ip operational leaves: enabled/mtu from the interface,
    // forwarding from the global sysctls (FreeBSD has no
    // per-interface forwarding switch to report instead).
    auto ipv4 = yang::child(*iface, "ipv4", "ietf-ip");
    ASSERT_TRUE(ipv4.has_value());
    EXPECT_EQ(yang::value(*ipv4, "enabled", "ietf-ip"),
        std::optional<std::string>("true"));
    EXPECT_TRUE(yang::value(*ipv4, "mtu", "ietf-ip").has_value());
    if (auto global = kernel::globalIpForwarding()) {
        EXPECT_EQ(yang::value(*ipv4, "forwarding", "ietf-ip"),
            std::optional<std::string>(global->ipv4 ? "true" : "false"));
        auto ipv6 = yang::child(*iface, "ipv6", "ietf-ip");
        ASSERT_TRUE(ipv6.has_value());
        EXPECT_EQ(yang::value(*ipv6, "forwarding", "ietf-ip"),
            std::optional<std::string>(global->ipv6 ? "true" : "false"));
    }
}

TEST(InterfacesApply, RejectsUnsupportedConfig)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    InterfacesPlugin plugin;
    auto apply = [&](const std::vector<std::pair<std::string, std::string>>& leaves) -> Result<> {
        std::optional<libyang::DataNode> tree;
        try {
            tree = build(schema, leaves);
        } catch (const std::exception& e) {
            return fail(std::string(e.what()));
        }
        if (!tree) {
            return fail("failed to build config tree");
        }
        return plugin.apply(tree, std::nullopt);
    };
    const std::string base = "/ietf-interfaces:interfaces/interface[name='lo0']";
    // Invalid/unsupported value: rejected at schema build or by apply().
    EXPECT_FALSE(apply({{std::format("{}/type", base), "iana-if-type:softwareLoopback"},
        {std::format("{}/link-up-down-trap-enable", base), "true"}}).has_value());
    EXPECT_FALSE(apply({{std::format("{}/type", base), "iana-if-type:softwareLoopback"},
        {std::format("{}/ietf-ip:ipv4/enabled", base), "false"}}).has_value());
    if (auto global = kernel::globalIpForwarding(); global && !global->ipv4) {
        // Differs from net.inet.ip.forwarding: no per-interface
        // switch exists, so this is refused naming the sysctl.
        auto rejected = apply({{std::format("{}/type", base),
                                    "iana-if-type:softwareLoopback"},
            {std::format("{}/ietf-ip:ipv4/forwarding", base), "true"}});
        ASSERT_FALSE(rejected.has_value());
        EXPECT_NE(rejected.error().message.find("net.inet.ip.forwarding"),
            std::string::npos);
    }
    EXPECT_FALSE(apply({{std::format("{}/type", base), "iana-if-type:softwareLoopback"},
        {std::format("{}/ietf-ip:ipv6/dup-addr-detect-transmits", base), "3"}}).has_value());
    EXPECT_FALSE(apply({{std::format("{}/type", base), "iana-if-type:softwareLoopback"},
        {std::format("{}/ietf-ip:ipv6/autoconf/create-temporary-addresses", base), "true"}}).has_value());
    // Type/clone-type conflict and unknown clone driver.
    EXPECT_FALSE(apply({{std::format("{}/type", base), "iana-if-type:ethernetCsmacd"},
        {std::format("{}/stelleri-interfaces:clone-type", base), "bridge"}}).has_value());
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
        {std::format("{}/type", bridge), "iana-if-type:bridge"},
        {std::format("{}/stelleri-interfaces:clone-type", bridge), "bridge"},
        {std::format("{}/stelleri-interfaces:bridge/maxaddr", bridge), "4000"},
        {std::format("{}/stelleri-interfaces:bridge/protocol", bridge), "rstp"},
        {std::format("{}/stelleri-interfaces:bridge/vlanfilter", bridge), "true"},
        {std::format("{}/stelleri-interfaces:bridge/member[name='epair0a']/untagged", bridge),
            "10"},
        {std::format("{}/stelleri-interfaces:bridge/member[name='epair0a']/learn", bridge),
            "false"},
        {"/ietf-interfaces:interfaces/interface[name='lagg0']/type",
            "iana-if-type:ieee8023adLag"},
        {"/ietf-interfaces:interfaces/interface[name='lagg0']" "/stelleri-interfaces:lagg-protocol", "lacp"},
        {"/ietf-interfaces:interfaces/interface[name='lagg0']" "/stelleri-interfaces:lagg/hash", "l2"},
        {"/ietf-interfaces:interfaces/interface[name='vxlan0']/type",
            "stelleri-if-type:vxlan"},
        {"/ietf-interfaces:interfaces/interface[name='vxlan0']" "/stelleri-interfaces:vxlan/vni", "100"},
        {"/ietf-interfaces:interfaces/interface[name='em0']/type",
            "iana-if-type:ethernetCsmacd"},
        {"/ietf-interfaces:interfaces/interface[name='em0']" "/stelleri-interfaces:carp[vhid='1']/advskew", "100"},
        {"/ietf-interfaces:interfaces/interface[name='em0']" "/ietf-ip:ipv4/address[ip='192.0.2.1']/prefix-length", "24"},
        {"/ietf-interfaces:interfaces/interface[name='em0']" "/ietf-ip:ipv4/address[ip='192.0.2.1']" "/stelleri-interfaces:vhid", "1"},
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
    EXPECT_FALSE(apply({{std::format("{}/type", lo), "iana-if-type:softwareLoopback"},
        {std::format("{}/stelleri-interfaces:bridge/maxaddr", lo), "10"}}).has_value());
    EXPECT_FALSE(apply({{std::format("{}/type", lo), "iana-if-type:softwareLoopback"},
        {std::format("{}/stelleri-interfaces:vxlan/vni", lo), "1"}}).has_value());
    EXPECT_FALSE(apply({{std::format("{}/type", lo), "iana-if-type:softwareLoopback"},
        {std::format("{}/stelleri-interfaces:lagg-protocol", lo), "lacp"}}).has_value());
    EXPECT_FALSE(apply({{std::format("{}/type", lo), "iana-if-type:softwareLoopback"},
        {std::format("{}/stelleri-interfaces:tunnel-source", lo), "192.0.2.1"},
        {std::format("{}/stelleri-interfaces:tunnel-destination", lo), "192.0.2.2"}})
        .has_value());
    // bind-tunnel-ni-name (tunnelfib) is gif/gre/vxlan/wg only.
    EXPECT_FALSE(apply({{std::format("{}/type", lo), "iana-if-type:softwareLoopback"},
        {std::format("{}/stelleri-interfaces:bind-tunnel-ni-name", lo), "red"}})
        .has_value());
    // carp and wlan are not clone types here.
    EXPECT_FALSE(apply(
        {{"/ietf-interfaces:interfaces/interface[name='carp0']/type",
             "iana-if-type:other"},
         {"/ietf-interfaces:interfaces/interface[name='carp0']" "/stelleri-interfaces:clone-type", "carp"}}).has_value());
    EXPECT_FALSE(apply(
        {{"/ietf-interfaces:interfaces/interface[name='wlan0']/type",
             "iana-if-type:ieee80211"},
         {"/ietf-interfaces:interfaces/interface[name='wlan0']" "/stelleri-interfaces:clone-type", "wlan"}}).has_value());
}

TEST(InterfacesConfig, ParsesBindTunnelNiName)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    const std::string ni =
        "/ietf-network-instance:network-instances/network-instance[name='red']";
    const std::string gif =
        "/ietf-interfaces:interfaces/interface[name='gif0']";
    auto parsed = build(schema, {
        {std::format("{}/stelleri-fib:fib", ni), "3"},
        {std::format("{}/type", gif), "stelleri-if-type:gif"},
        {std::format("{}/stelleri-interfaces:clone-type", gif), "gif"},
        {std::format("{}/stelleri-interfaces:bind-tunnel-ni-name", gif), "red"},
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
        {std::format("{}/type", base), "stelleri-if-type:geneve"},
        {std::format("{}/stelleri-interfaces:clone-type", base), "geneve"},
        {std::format("{}/stelleri-interfaces:geneve/mode", base), "l3"},
        {std::format("{}/stelleri-interfaces:geneve/vni", base), "100"},
        {std::format("{}/stelleri-interfaces:geneve/local", base), "192.0.2.1"},
        {std::format("{}/stelleri-interfaces:geneve/remote", base), "192.0.2.2"},
        {std::format("{}/stelleri-interfaces:geneve/df", base), "inherit"},
        {std::format("{}/stelleri-interfaces:geneve/ttl-inherit", base), "true"},
        {std::format("{}/stelleri-interfaces:geneve/learn", base), "false"},
        {std::format("{}/stelleri-interfaces:promisc", base), "true"},
        {std::format("{}/stelleri-interfaces:media-instance", base), "2"},
        {std::format("{}/ietf-ip:ipv6/address[ip='2001:db8::']/prefix-length", base),
            "64"},
        {std::format("{}/ietf-ip:ipv6/address[ip='2001:db8::']/stelleri-interfaces:anycast", base), "true"},
        {std::format("{}/ietf-ip:ipv6/address[ip='2001:db8::']/stelleri-interfaces:prefer-source", base), "true"},
        {std::format("{}/ietf-ip:ipv6/address[ip='2001:db8::']/stelleri-interfaces:eui64", base), "true"},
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
        {std::format("{}/type", base), "iana-if-type:softwareLoopback"},
        {std::format("{}/stelleri-interfaces:geneve/vni", base), "100"},
    });
    ASSERT_TRUE(tree.has_value());
    EXPECT_FALSE(plugin.apply(tree, std::nullopt).has_value());
}

TEST(InterfacesConfig, ParsesWgCarpPfsyncOvpnMaclabelRename)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    const std::string zeroKey =
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    auto parsed = build(schema, {
        {"/ietf-interfaces:interfaces/interface[name='wg0']/type",
            "stelleri-if-type:wg"},
        {"/ietf-interfaces:interfaces/interface[name='wg0']" "/stelleri-interfaces:clone-type", "wg"},
        {"/ietf-interfaces:interfaces/interface[name='wg0']" "/stelleri-interfaces:wg/private-key", zeroKey},
        {"/ietf-interfaces:interfaces/interface[name='wg0']" "/stelleri-interfaces:wg/listen-port", "51820"},
        {"/ietf-interfaces:interfaces/interface[name='wg0']" "/stelleri-interfaces:wg/fwmark", "3"},
        {std::format("/ietf-interfaces:interfaces/interface[name='wg0']/stelleri-interfaces:wg/peer[public-key='{}']/endpoint-address", zeroKey), "192.0.2.1"},
        {std::format("/ietf-interfaces:interfaces/interface[name='wg0']/stelleri-interfaces:wg/peer[public-key='{}']/endpoint-port", zeroKey), "51820"},
        {std::format("/ietf-interfaces:interfaces/interface[name='wg0']/stelleri-interfaces:wg/peer[public-key='{}']/allowed-ips", zeroKey), "10.0.0.0/24"},
        {"/ietf-interfaces:interfaces/interface[name='em0']/type",
            "iana-if-type:ethernetCsmacd"},
        {"/ietf-interfaces:interfaces/interface[name='em0']" "/stelleri-interfaces:carp[vhid='1']/peer", "192.0.2.2"},
        {"/ietf-interfaces:interfaces/interface[name='em0']" "/stelleri-interfaces:carp[vhid='1']/peer6", "2001:db8::2"},
        {"/ietf-interfaces:interfaces/interface[name='em0']" "/stelleri-interfaces:carp[vhid='1']/version", "vrrpv3"},
        {"/ietf-interfaces:interfaces/interface[name='em0']" "/stelleri-interfaces:carp[vhid='1']/vrrp-priority", "100"},
        {"/ietf-interfaces:interfaces/interface[name='em0']" "/stelleri-interfaces:carp[vhid='1']/vrrp-interval", "100"},
        {"/ietf-interfaces:interfaces/interface[name='em0']" "/stelleri-interfaces:maclabel", "mls/2"},
        {"/ietf-interfaces:interfaces/interface[name='pfsync0']/type",
            "stelleri-if-type:pfsync"},
        {"/ietf-interfaces:interfaces/interface[name='pfsync0']" "/stelleri-interfaces:pfsync/sync-peer", "ff12::f0"},
        {"/ietf-interfaces:interfaces/interface[name='pfsync0']" "/stelleri-interfaces:pfsync/version", "1400"},
        {"/ietf-interfaces:interfaces/interface[name='ovpn0']/type",
            "stelleri-if-type:ovpn"},
        {"/ietf-interfaces:interfaces/interface[name='ovpn0']" "/stelleri-interfaces:ovpn/ifmode", "pointopoint"},
        {"/ietf-interfaces:interfaces/interface[name='vpn0']/type",
            "stelleri-if-type:wg"},
        {"/ietf-interfaces:interfaces/interface[name='vpn0']" "/stelleri-interfaces:clone-type", "wg"},
        {"/ietf-interfaces:interfaces/interface[name='vpn0']" "/stelleri-interfaces:rename-from", "wg9"},
    });
    ASSERT_TRUE(parsed.has_value());
    auto wgIface = parsed->findPath(
        "/ietf-interfaces:interfaces/interface[name='wg0']");
    ASSERT_TRUE(wgIface.has_value());
    auto wg = localyang::child(*wgIface, "wg");
    ASSERT_TRUE(wg.has_value());
    EXPECT_EQ(localyang::u32(*wg, "listen-port"), 51820u);
    EXPECT_EQ(localyang::children(*wg, "peer").size(), 1u);
    auto em = parsed->findPath(
        "/ietf-interfaces:interfaces/interface[name='em0']");
    ASSERT_TRUE(em.has_value());
    EXPECT_EQ(localyang::value(*em, "maclabel"), "mls/2");
    auto carp = localyang::children(*em, "carp");
    ASSERT_EQ(carp.size(), 1u);
    EXPECT_EQ(localyang::value(carp[0], "version"), "vrrpv3");
    EXPECT_EQ(localyang::u32(carp[0], "vrrp-priority"), 100u);
    auto pfsyncIface = parsed->findPath(
        "/ietf-interfaces:interfaces/interface[name='pfsync0']");
    ASSERT_TRUE(pfsyncIface.has_value());
    auto pfsync = localyang::child(*pfsyncIface, "pfsync");
    ASSERT_TRUE(pfsync.has_value());
    EXPECT_EQ(localyang::value(*pfsync, "sync-peer"), "ff12::f0");
    EXPECT_EQ(localyang::u32(*pfsync, "version"), 1400u);
    auto vpn = parsed->findPath(
        "/ietf-interfaces:interfaces/interface[name='vpn0']");
    ASSERT_TRUE(vpn.has_value());
    EXPECT_EQ(localyang::value(*vpn, "rename-from"), "wg9");
}

TEST(InterfacesApply, RejectsWgOvpnPppAndBadCarp)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    InterfacesPlugin plugin;
    auto apply = [&](const std::vector<std::pair<std::string, std::string>>& leaves) {
        auto tree = build(schema, leaves);
        EXPECT_TRUE(tree.has_value());
        return plugin.apply(tree, std::nullopt);
    };
    const std::string lo = "/ietf-interfaces:interfaces/interface[name='lo0']";
    // wg/ovpn containers on the wrong driver.
    EXPECT_FALSE(apply({{std::format("{}/type", lo), "iana-if-type:softwareLoopback"},
        {std::format("{}/stelleri-interfaces:wg/listen-port", lo), "51820"}}).has_value());
    EXPECT_FALSE(apply({{std::format("{}/type", lo), "iana-if-type:softwareLoopback"},
        {std::format("{}/stelleri-interfaces:ovpn/ifmode", lo), "broadcast"}}).has_value());
    // ppp/sppp/pppoe are netgraph, not clone types.
    for (const char* clone : {"ppp", "sppp", "pppoe"}) {
        const std::string base =
            "/ietf-interfaces:interfaces/interface[name='ppp0']";
        EXPECT_FALSE(apply({{std::format("{}/type", base), "iana-if-type:ppp"},
            {std::format("{}/stelleri-interfaces:clone-type", base), clone}}).has_value())
            << clone;
    }
    // rename-from naming itself.
    EXPECT_FALSE(apply({{std::format("{}/type", lo), "iana-if-type:softwareLoopback"},
        {std::format("{}/stelleri-interfaces:rename-from", lo), "lo0"}}).has_value());
    // VRRP leaves without version vrrpv3.
    EXPECT_FALSE(apply({{std::format("{}/type", lo), "iana-if-type:softwareLoopback"},
        {std::format("{}/stelleri-interfaces:carp[vhid='1']/vrrp-priority", lo), "100"}})
        .has_value());
    // wg peer endpoint without port (fails before kernel writes:
    // lo0 is not a wg interface, so requireDriver rejects first).
    EXPECT_FALSE(apply({{std::format("{}/type", lo), "iana-if-type:softwareLoopback"},
        {std::format("{}/stelleri-interfaces:wg/peer[public-key='AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=']/endpoint-address", lo), "192.0.2.1"}}).has_value());
}

TEST(InterfacesOperational, WgStateBinaryKeyPredicate)
{
    // A 32-byte key whose base64 contains '+', '/' and '=' padding:
    // the wg-state peer list is keyed by the binary public-key, so
    // the operational fill addresses it as
    // peer[public-key='<base64>']. That predicate form (and the
    // create-entry-first fallback) must round-trip through libyang.
    SchemaContext schema(STELLERI_YANG_DIR);
    auto parsed = build(schema, {
        {"/ietf-interfaces:interfaces/interface[name='wg0']/type",
            "iana-if-type:other"},
    });
    ASSERT_TRUE(parsed.has_value());
    auto iface = parsed->findPath(
        "/ietf-interfaces:interfaces/interface[name='wg0']");
    ASSERT_TRUE(iface.has_value());

    std::vector<std::uint8_t> keyBytes(32, 0);
    keyBytes[0] = 0xfb;
    keyBytes[1] = 0xff;
    keyBytes[2] = 0xfe;
    const std::string key = kernel::base64Encode(keyBytes.data(),
        keyBytes.size());
    ASSERT_NE(key.find('+'), std::string::npos) << key;
    ASSERT_NE(key.find('/'), std::string::npos) << key;
    ASSERT_EQ(key.back(), '=') << key;

    const std::string peer = std::format("wg-state/peer[public-key='{}']", key);
    bool added = localyang::add(*iface, std::format("{}/rx-bytes", peer), "1234", true);
    if (!added) {
        // Same fallback the plugin uses: create the entry through
        // its key leaf, then address it by predicate.
        ASSERT_TRUE(localyang::add(*iface, "wg-state/peer/public-key",
            key, true));
        added = localyang::add(*iface, std::format("{}/rx-bytes", peer), "1234", true);
    }
    ASSERT_TRUE(added);
    ASSERT_TRUE(localyang::add(*iface, std::format("{}/tx-bytes", peer), "5678", true));

    auto found = iface->findPath(
        std::format("stelleri-interfaces:wg-state/peer[public-key='{}']/rx-bytes", key));
    ASSERT_TRUE(found.has_value());
    EXPECT_EQ(found->asTerm().valueStr(), "1234");
}

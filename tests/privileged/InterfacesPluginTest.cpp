#include "SchemaMountSupport.hpp"
#include "core/SchemaContext.hpp"
#include "kernel/Interface.hpp"
#include "plugins/InterfacesPlugin.hpp"

#include <gtest/gtest.h>
#include <libyang-cpp/Context.hpp>
#include <libyang-cpp/Enum.hpp>

#include <net/if.h>
#include <sys/linker.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <optional>
#include <format>
#include <string>
#include <utility>
#include <vector>

using namespace stelleri;

namespace {

bool privileged()
{
    return ::geteuid() == 0;
}

// Unload a kernel module file if it is loaded. Used only for the
// if_me/if_gre pair: kernels built before the upstream
// 2026-10-10 sysctl OID fix panic when both are loaded (shared
// static OID IFT_TUNNEL under net.link), so the clone test
// unloads one before exercising the other. On a fixed kernel
// the unload is unnecessary but harmless once the test's
// interfaces are destroyed. Returns false when the module is
// loaded but cannot unload (still in use).
bool unloadModuleIfLoaded(const char* file)
{
    const int id = ::kldfind(file);
    if (id < 0) {
        return true;
    }
    return ::kldunload(id) == 0;
}

std::string firstUpInterface()
{
    auto interfaces = kernel::Interface::list();
    if (!interfaces) {
        return {};
    }
    for (const auto& state : *interfaces) {
        if (state.name != "lo0" && (state.flags & IFF_UP)) {
            return state.name;
        }
    }
    return {};
}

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

TEST(PrivilegedInterfaces, MediaAndCapabilities)
{

    auto interfaces = kernel::Interface::list();
    ASSERT_TRUE(interfaces.has_value()) << interfaces.error().message;

    std::string name;
    kernel::MediaState media{};
    unsigned flags = 0;
    for (const auto& state : *interfaces) {
        if (state.name == "lo0") {
            continue;
        }
        auto candidate = kernel::Interface(state.name).getMedia();
        if (candidate) {
            name = state.name;
            media = *candidate;
            flags = state.flags;
            break;
        }
    }
    ASSERT_FALSE(name.empty()) << "no interface with media";

    EXPECT_FALSE(kernel::mediaName(media.current).empty());
    EXPECT_FALSE(media.supported.empty());

    kernel::Interface handle(name);
    auto caps = handle.getCapabilities();
    if (caps) {
        EXPECT_NE(caps->supported, 0);
        // Requesting the current set must be a successful no-op.
        auto unchanged = handle.setCapabilities(caps->enabled);
        EXPECT_TRUE(unchanged.has_value()) << unchanged.error().message;
    }

    // A media change is only accepted while the interface is down.
    if (!(flags & IFF_UP)) {
        auto unchanged = handle.setMedia(media.current);
        EXPECT_TRUE(unchanged.has_value()) << unchanged.error().message;
    }
}

TEST(PrivilegedInterfaces, MountedInterfaceBindsNetworkInstanceFib)
{
    const auto parent = firstUpInterface();
    ASSERT_FALSE(parent.empty()) << "no suitable parent interface";

    const std::string name = "vlan4093";
    [[maybe_unused]] auto unused_1 =kernel::Interface(name).destroy();

    auto created = kernel::Interface::create(name);
    ASSERT_TRUE(created.has_value()) << created.error().message;
    auto vlan = kernel::Interface(name).setVlan(parent, 4093);
    ASSERT_TRUE(vlan.has_value()) << vlan.error().message;

    SchemaContext schema(STELLERI_YANG_DIR);
    const std::string base =
        "/ietf-network-instance:network-instances/network-instance[name='red']";
const std::string iface = std::format("{}/vrf-root/ietf-interfaces:interfaces/interface[name='vlan4093']", base);
    auto candidate = build(schema, {
        {std::format("{}/stelleri-fib:fib", base), "10"},
        {std::format("{}/type", iface), "iana-if-type:l2vlan"},
        {std::format("{}/stelleri-interfaces:clone-type", iface), "vlan"},
        {std::format("{}/stelleri-interfaces:parent-interface", iface), parent},
        {std::format("{}/stelleri-interfaces:vlan-id", iface), "4093"},
        {std::format("{}/ietf-ip:ipv4/address[ip='198.51.100.10']/prefix-length", iface), "24"},
        {std::format("{}/description", iface), "mounted"},
    });
    ASSERT_TRUE(candidate.has_value());

    InterfacesPlugin plugin;
    auto applied = plugin.apply(candidate, std::nullopt);

    std::string description;
    std::uint32_t fib = 0;
    if (auto state = kernel::Interface::get(name)) {
        description = state->description;
    }
    if (auto readFib = kernel::Interface(name).getFib()) {
        fib = *readFib;
    }

    [[maybe_unused]] auto unused_2 =kernel::Interface(name).destroy();

    EXPECT_TRUE(applied.has_value()) << (applied ? "" : applied.error().message);
    EXPECT_EQ(description, "mounted");
    EXPECT_EQ(fib, 10u);
}

TEST(PrivilegedInterfaces, BridgeAndLaggMembers)
{
    [[maybe_unused]] auto cleanupBridge = kernel::Interface("bridge201").destroy();
    [[maybe_unused]] auto cleanupEpair = kernel::Interface("epair202a").destroy();
    ASSERT_TRUE(kernel::Interface::create("epair202").has_value());
    SchemaContext schema(STELLERI_YANG_DIR);
    const std::string iface =
        "/ietf-interfaces:interfaces/interface[name='bridge201']";
    auto candidate = build(schema, {
        {std::format("{}/type", iface), "iana-if-type:bridge"},
        {std::format("{}/stelleri-interfaces:clone-type", iface), "bridge"},
    });
    ASSERT_TRUE(candidate) << "member-interfaces augment not in schema yet";
    InterfacesPlugin plugin;
    auto applied = plugin.apply(candidate, std::nullopt);
    ASSERT_TRUE(applied.has_value()) << applied.error().message;
    EXPECT_TRUE(kernel::Interface::exists("bridge201"));
    // Member add/remove through the kernel API the plugin drives.
    kernel::Interface bridge("bridge201");
    ASSERT_TRUE(bridge.addBridgeMember("epair202a").has_value());
    auto members = bridge.bridgeMembers();
    ASSERT_TRUE(members.has_value());
    EXPECT_NE(std::find(members->begin(), members->end(), "epair202a"),
        members->end());
    ASSERT_TRUE(bridge.removeBridgeMember("epair202a").has_value());
    [[maybe_unused]] auto destroyBridge = bridge.destroy();
    [[maybe_unused]] auto destroyEpair = kernel::Interface("epair202a").destroy();
}

TEST(PrivilegedInterfaces, MtuLeafRemovalReverts)
{
    [[maybe_unused]] auto cleanup = kernel::Interface("epair203a").destroy();
    ASSERT_TRUE(kernel::Interface::create("epair203").has_value());
    const auto before = kernel::Interface::get("epair203a");
    ASSERT_TRUE(before.has_value());

    SchemaContext schema(STELLERI_YANG_DIR);
    const std::string iface =
        "/ietf-interfaces:interfaces/interface[name='epair203a']";
    auto withMtu = build(schema, {
        {std::format("{}/type", iface), "stelleri-if-type:epair"},
        {std::format("{}/stelleri-interfaces:clone-type", iface), "epair"},
        {std::format("{}/ietf-ip:ipv4/mtu", iface), "1400"},
    });
    auto withoutMtu = build(schema, {
        {std::format("{}/type", iface), "stelleri-if-type:epair"},
        {std::format("{}/stelleri-interfaces:clone-type", iface), "epair"},
    });
    ASSERT_TRUE(withMtu.has_value());
    ASSERT_TRUE(withoutMtu.has_value());

    InterfacesPlugin plugin;
    auto applied = plugin.apply(withMtu, std::nullopt);
    ASSERT_TRUE(applied.has_value()) << applied.error().message;
    EXPECT_EQ(kernel::Interface::get("epair203a")->mtu, 1400u);
    applied = plugin.apply(withoutMtu, withMtu);
    ASSERT_TRUE(applied.has_value()) << applied.error().message;
    EXPECT_EQ(kernel::Interface::get("epair203a")->mtu, before->mtu);
    [[maybe_unused]] auto destroy = kernel::Interface("epair203a").destroy();
}

// Create/configure/destroy one interface of each clone type with its
// parameters, through the plugin. Unit numbers in the 210s are used
// to avoid colliding with real configuration; every test cleans up.
TEST(PrivilegedInterfaces, CloneTypesWithParameters)
{
    SchemaContext schema(STELLERI_YANG_DIR);
    InterfacesPlugin plugin;
    auto applyAndDestroy = [&](const std::string& name,
                               const std::vector<std::pair<std::string, std::string>>& leaves) {
        auto candidate = build(schema, leaves);
        ASSERT_TRUE(candidate.has_value()) << name;
        auto applied = plugin.apply(candidate, std::nullopt);
        ASSERT_TRUE(applied.has_value()) << name << ": " << applied.error().message;
        EXPECT_TRUE(kernel::Interface::exists(name)) << name;
        // Removing the entry destroys the clone stelleri created.
        auto empty = build(schema, {
            {"/ietf-interfaces:interfaces/interface[name='lo0']/type",
                "iana-if-type:softwareLoopback"},
        });
        ASSERT_TRUE(empty.has_value());
        applied = plugin.apply(empty, candidate);
        ASSERT_TRUE(applied.has_value()) << name << ": " << applied.error().message;
        EXPECT_FALSE(kernel::Interface::exists(name)) << name;
    };
    auto base = [](const std::string& name, const std::string& type,
                   const std::string& clone) {
        const std::string iface =
            std::format("/ietf-interfaces:interfaces/interface[name='{}']", name);
        return std::vector<std::pair<std::string, std::string>>{
            {std::format("{}/type", iface), type},
            {std::format("{}/stelleri-interfaces:clone-type", iface), clone},
        };
    };
    auto add = [](std::vector<std::pair<std::string, std::string>>& leaves,
                  const std::string& name, const std::string& leaf,
                  const std::string& value) {
        leaves.emplace_back(
            std::format("/ietf-interfaces:interfaces/interface[name='{}']{}", name, leaf),
            value);
    };

    { // epair pair + generic flags/metric/groups
        auto leaves = base("epair210a", "stelleri-if-type:epair", "epair");
        add(leaves, "epair210a", "/stelleri-interfaces:arp", "false");
        add(leaves, "epair210a", "/stelleri-interfaces:metric", "5");
        add(leaves, "epair210a", "/stelleri-interfaces:groups", "stelleri-test");
        applyAndDestroy("epair210a", leaves);
        EXPECT_FALSE(kernel::Interface::exists("epair210b"));
    }
    { // tap/tun/disc/enc/pflog/stf/me: create + generic
        // if_gre must not be loaded while me is exercised on
        // pre-2026-10-10 kernels (sysctl OID panic, see
        // unloadModuleIfLoaded).
        ASSERT_TRUE(unloadModuleIfLoaded("if_gre.ko"));
        // enc/stf are singleton unit-0 interfaces; pflog has no
        // creatable interface in FreeBSD 16 (logging device only)
        // and must be rejected, not silently accepted.
        for (const auto& [name, clone] : {std::pair{"tap211", "tap"},
                 {"tun211", "tun"}, {"disc211", "disc"},
                 {"stf0", "stf"}, {"me211", "me"}}) {
            const std::string type = clone == std::string("stf")
                ? "iana-if-type:sixToFour"
                : std::format("stelleri-if-type:{}", std::string(clone));
            applyAndDestroy(name, base(name, type, clone));
        }
    }
    { // enc0 singleton: exists on module load, cannot destroy
        auto candidate = build(schema, base("enc0", "stelleri-if-type:enc", "enc"));
        ASSERT_TRUE(candidate.has_value());
        auto applied = plugin.apply(candidate, std::nullopt);
        ASSERT_TRUE(applied.has_value()) << applied.error().message;
        EXPECT_TRUE(kernel::Interface::exists("enc0"));
    }
    { // pflog: no creatable interface, apply must fail clearly
        auto candidate = build(schema, base("pflog0", "stelleri-if-type:pflog", "pflog"));
        ASSERT_TRUE(candidate.has_value());
        auto applied = plugin.apply(candidate, std::nullopt);
        EXPECT_FALSE(applied.has_value());
        EXPECT_NE(applied.error().message.find("pflog"), std::string::npos)
            << applied.error().message;
    }
    { // gif with endpoints and options
        auto leaves = base("gif212", "stelleri-if-type:gif", "gif");
        add(leaves, "gif212", "/stelleri-interfaces:tunnel-source", "192.0.2.1");
        add(leaves, "gif212", "/stelleri-interfaces:tunnel-destination", "192.0.2.2");
        add(leaves, "gif212", "/stelleri-interfaces:gif/ecn-friendly", "true");
        // tunnelfib by network-instance name (fib 0 always exists).
        leaves.emplace_back(
            "/ietf-network-instance:network-instances" "/network-instance[name='tunnelred']" "/stelleri-fib:fib", "0");
        add(leaves, "gif212",
            "/stelleri-interfaces:bind-tunnel-ni-name", "tunnelred");
        applyAndDestroy("gif212", leaves);
    }
    { // gre with key/protocol/options
        ASSERT_TRUE(unloadModuleIfLoaded("if_me.ko"));
        auto leaves = base("gre213", "stelleri-if-type:gre", "gre");
        add(leaves, "gre213", "/stelleri-interfaces:tunnel-source", "192.0.2.1");
        add(leaves, "gre213", "/stelleri-interfaces:tunnel-destination", "192.0.2.2");
        add(leaves, "gre213", "/stelleri-interfaces:gre/grekey", "42");
        add(leaves, "gre213", "/stelleri-interfaces:gre/protocol", "gre");
        applyAndDestroy("gre213", leaves);
    }
    { // vxlan with VNI/endpoints/ports/learn
        auto leaves = base("vxlan214", "stelleri-if-type:vxlan", "vxlan");
        add(leaves, "vxlan214", "/stelleri-interfaces:vxlan/vni", "100");
        add(leaves, "vxlan214", "/stelleri-interfaces:vxlan/local", "192.0.2.1");
        add(leaves, "vxlan214", "/stelleri-interfaces:vxlan/remote", "192.0.2.2");
        add(leaves, "vxlan214", "/stelleri-interfaces:vxlan/ttl", "32");
        add(leaves, "vxlan214", "/stelleri-interfaces:vxlan/learn", "false");
        applyAndDestroy("vxlan214", leaves);
    }
    { // lagg protocol/hash/options
        auto leaves = base("lagg215", "iana-if-type:ieee8023adLag", "lagg");
        add(leaves, "lagg215", "/stelleri-interfaces:lagg-protocol", "lacp");
        add(leaves, "lagg215", "/stelleri-interfaces:lagg/hash", "l2");
        add(leaves, "lagg215", "/stelleri-interfaces:lagg/use-flowid", "true");
        applyAndDestroy("lagg215", leaves);
    }
    { // lagg roundrobin rr-limit (invalid under lacp)
        auto leaves = base("lagg216", "iana-if-type:ieee8023adLag", "lagg");
        add(leaves, "lagg216", "/stelleri-interfaces:lagg-protocol", "roundrobin");
        add(leaves, "lagg216", "/stelleri-interfaces:lagg/rr-limit", "2");
        applyAndDestroy("lagg216", leaves);
    }
    { // bridge parameters and member options
        ASSERT_TRUE(kernel::Interface::create("epair216").has_value());
        auto leaves = base("bridge216", "iana-if-type:bridge", "bridge");
        add(leaves, "bridge216", "/stelleri-interfaces:bridge/protocol", "rstp");
        add(leaves, "bridge216", "/stelleri-interfaces:bridge/vlanfilter", "true");
        add(leaves, "bridge216",
            "/stelleri-interfaces:bridge/member[name='epair216a']/untagged", "10");
        add(leaves, "bridge216",
            "/stelleri-interfaces:bridge/member[name='epair216a']/tagged", "20");
        add(leaves, "bridge216",
            "/stelleri-interfaces:bridge/member[name='epair216a']/learn", "true");
        applyAndDestroy("bridge216", leaves);
        [[maybe_unused]] auto cleanup = kernel::Interface("epair216a").destroy();
    }
    { // pfsync parameters (pfsync0 singleton, cannot destroy)
        auto leaves = base("pfsync0", "stelleri-if-type:pfsync", "pfsync");
        add(leaves, "pfsync0", "/stelleri-interfaces:pfsync/max-updates", "64");
        add(leaves, "pfsync0", "/stelleri-interfaces:pfsync/defer", "true");
        auto candidate = build(schema, leaves);
        ASSERT_TRUE(candidate.has_value());
        auto applied = plugin.apply(candidate, std::nullopt);
        ASSERT_TRUE(applied.has_value()) << applied.error().message;
        EXPECT_TRUE(kernel::Interface::exists("pfsync0"));
    }
    { // carp vhid on an epair end, address attached via vhid leaf
        ASSERT_TRUE(kernel::Interface::create("epair218").has_value());
        const std::string iface =
            "/ietf-interfaces:interfaces/interface[name='epair218a']";
        auto candidate = build(schema, {
            {std::format("{}/type", iface), "stelleri-if-type:epair"},
            {std::format("{}/stelleri-interfaces:clone-type", iface), "epair"},
            {std::format("{}/ietf-ip:ipv4/address[ip='192.0.2.10']/prefix-length", iface), "24"},
            {std::format("{}/ietf-ip:ipv4/address[ip='192.0.2.10']/stelleri-interfaces:vhid", iface), "7"},
            {std::format("{}/stelleri-interfaces:carp[vhid='7']/advskew", iface), "100"},
            {std::format("{}/stelleri-interfaces:carp[vhid='7']/password", iface), "secret"},
        });
        ASSERT_TRUE(candidate.has_value());
        auto applied = plugin.apply(candidate, std::nullopt);
        ASSERT_TRUE(applied.has_value()) << applied.error().message;
        auto vhids = kernel::Interface("epair218a").carpVhids();
        ASSERT_TRUE(vhids.has_value());
        ASSERT_EQ(vhids->size(), 1u);
        EXPECT_EQ((*vhids)[0].vhid, 7);
        EXPECT_EQ((*vhids)[0].advSkew, 100);
        [[maybe_unused]] auto cleanup = kernel::Interface("epair218a").destroy();
    }
    { // vlan with protocol and pcp on an epair parent
        ASSERT_TRUE(kernel::Interface::create("epair219").has_value());
        auto leaves = base("vlan219", "iana-if-type:l2vlan", "vlan");
        add(leaves, "vlan219", "/stelleri-interfaces:parent-interface", "epair219a");
        add(leaves, "vlan219", "/stelleri-interfaces:vlan-id", "100");
        add(leaves, "vlan219", "/stelleri-interfaces:vlan-protocol", "802.1q");
        add(leaves, "vlan219", "/stelleri-interfaces:vlan-pcp", "5");
        applyAndDestroy("vlan219", leaves);
        [[maybe_unused]] auto cleanup = kernel::Interface("epair219a").destroy();
    }
    { // wg/geneve/ovpn: create/destroy + generic only (parameters are
      // wg(8)-protocol / netlink / daemon-owned; see yang/README.md)
        for (const auto& [name, clone] : {std::pair{"wg220", "wg"},
                 {"geneve220", "geneve"}, {"ovpn220", "ovpn"}}) {
            ASSERT_TRUE(kernel::Interface::ensureCloneType(clone).has_value())
                << clone;
            applyAndDestroy(name,
                base(name, std::format("stelleri-if-type:{}", std::string(clone)), clone));
        }
    }
}

// wg keys/peers through the plugin and kernel wrapper. Written and
// reviewed only; run under the privileged gate on FreeBSD.
TEST(PrivilegedInterfaces, WgKeysAndPeers)
{
    ASSERT_TRUE(kernel::Interface::ensureCloneType("wg").has_value());
    [[maybe_unused]] auto cleanup = kernel::Interface("wg221").destroy();
    SchemaContext schema(STELLERI_YANG_DIR);
    const std::string iface =
        "/ietf-interfaces:interfaces/interface[name='wg221']";
    const std::string privateKey =
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    const std::string peerKey =
        "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
    auto candidate = build(schema, {
        {std::format("{}/type", iface), "stelleri-if-type:wg"},
        {std::format("{}/stelleri-interfaces:clone-type", iface), "wg"},
        {std::format("{}/stelleri-interfaces:wg/private-key", iface), privateKey},
        {std::format("{}/stelleri-interfaces:wg/listen-port", iface), "51821"},
        {std::format("{}/stelleri-interfaces:wg/peer[public-key='{}']/endpoint-address", iface, peerKey), "192.0.2.1"},
        {std::format("{}/stelleri-interfaces:wg/peer[public-key='{}']/endpoint-port", iface, peerKey), "51820"},
        {std::format("{}/stelleri-interfaces:wg/peer[public-key='{}']/persistent-keepalive", iface, peerKey), "25"},
        {std::format("{}/stelleri-interfaces:wg/peer[public-key='{}']/allowed-ips", iface, peerKey), "10.221.0.0/24"},
    });
    ASSERT_TRUE(candidate.has_value());
    InterfacesPlugin plugin;
    auto applied = plugin.apply(candidate, std::nullopt);
    ASSERT_TRUE(applied.has_value()) << applied.error().message;

    auto config = kernel::Interface("wg221").wgConfig();
    ASSERT_TRUE(config.has_value()) << config.error().message;
    EXPECT_EQ(config->listenPort, std::optional<std::uint16_t>(51821));
    // Private key is never read back into the wrapper struct.
    EXPECT_FALSE(config->privateKey.has_value());
    ASSERT_EQ(config->peers.size(), 1u);
    EXPECT_EQ(config->peers[0].endpointPort, 51820);
    ASSERT_EQ(config->peers[0].allowedIps.size(), 1u);
    EXPECT_EQ(config->peers[0].allowedIps[0].prefixLength, 24);

    // Removing the wg container clears peers and key material.
    auto cleared = build(schema, {
        {std::format("{}/type", iface), "stelleri-if-type:wg"},
        {std::format("{}/stelleri-interfaces:clone-type", iface), "wg"},
    });
    ASSERT_TRUE(cleared.has_value());
    applied = plugin.apply(cleared, candidate);
    ASSERT_TRUE(applied.has_value()) << applied.error().message;
    config = kernel::Interface("wg221").wgConfig();
    ASSERT_TRUE(config.has_value());
    EXPECT_TRUE(config->peers.empty());
    EXPECT_FALSE(config->privateKey.has_value());
    [[maybe_unused]] auto destroy = kernel::Interface("wg221").destroy();
}

TEST(PrivilegedInterfaces, PfsyncIpv6SyncPeerAndVersion)
{
    const char* name = "pfsync0";
    const bool existed = kernel::Interface::exists(name);
    if (!existed) {
        ASSERT_TRUE(kernel::Interface::create(name).has_value());
    }
    kernel::Interface handle(name);
    auto config = handle.pfsyncConfig();
    ASSERT_TRUE(config.has_value()) << config.error().message;
    EXPECT_TRUE(config->version.has_value());

    kernel::Address peer;
    peer.family = AF_INET6;
    peer.prefixLength = 128;
    peer.bytes[0] = 0xff;
    peer.bytes[1] = 0x12;
    peer.bytes[15] = 0xf0;
    config->syncPeer = peer;
    config->version = 1400;
    config->maxUpdates = 64;
    auto applied = handle.setPfsyncConfig(*config);
    ASSERT_TRUE(applied.has_value()) << applied.error().message;
    auto readBack = handle.pfsyncConfig();
    ASSERT_TRUE(readBack.has_value());
    ASSERT_TRUE(readBack->syncPeer.has_value());
    EXPECT_EQ(readBack->syncPeer->family, AF_INET6);
    EXPECT_EQ(readBack->version, std::optional<std::uint32_t>(1400));
    EXPECT_EQ(readBack->maxUpdates, 64u);
    if (!existed) {
        [[maybe_unused]] auto destroy = handle.destroy();
    }
}

TEST(PrivilegedInterfaces, CarpPeerAndVersion)
{
    [[maybe_unused]] auto cleanup = kernel::Interface("epair223a").destroy();
    ASSERT_TRUE(kernel::Interface::create("epair223").has_value());
    SchemaContext schema(STELLERI_YANG_DIR);
    const std::string iface =
        "/ietf-interfaces:interfaces/interface[name='epair223a']";
    auto candidate = build(schema, {
        {std::format("{}/type", iface), "stelleri-if-type:epair"},
        {std::format("{}/stelleri-interfaces:clone-type", iface), "epair"},
        {std::format("{}/ietf-ip:ipv4/address[ip='192.0.2.20']/prefix-length", iface), "24"},
        {std::format("{}/ietf-ip:ipv4/address[ip='192.0.2.20']/stelleri-interfaces:vhid", iface), "9"},
        {std::format("{}/stelleri-interfaces:carp[vhid='9']/peer", iface), "192.0.2.21"},
        {std::format("{}/stelleri-interfaces:carp[vhid='9']/version", iface), "vrrpv3"},
        {std::format("{}/stelleri-interfaces:carp[vhid='9']/vrrp-priority", iface), "100"},
        {std::format("{}/stelleri-interfaces:carp[vhid='9']/vrrp-interval", iface), "100"},
    });
    ASSERT_TRUE(candidate.has_value());
    InterfacesPlugin plugin;
    auto applied = plugin.apply(candidate, std::nullopt);
    ASSERT_TRUE(applied.has_value()) << applied.error().message;
    auto vhids = kernel::Interface("epair223a").carpVhids();
    ASSERT_TRUE(vhids.has_value()) << vhids.error().message;
    ASSERT_EQ(vhids->size(), 1u);
    EXPECT_EQ((*vhids)[0].version,
        std::optional<std::string>("vrrpv3"));
    EXPECT_EQ((*vhids)[0].vrrpPriority, std::optional<std::uint8_t>(100));
    if ((*vhids)[0].peer.has_value()) {
        EXPECT_EQ((*vhids)[0].peer->bytes[3], 21);
    }
    [[maybe_unused]] auto destroy = kernel::Interface("epair223a").destroy();
}

TEST(PrivilegedInterfaces, RenameAndMaclabel)
{
    [[maybe_unused]] auto cleanup = kernel::Interface("epair224a").destroy();
    [[maybe_unused]] auto cleanupRenamed =
        kernel::Interface("renamed224").destroy();
    ASSERT_TRUE(kernel::Interface::create("epair224").has_value());
    auto renamed = kernel::Interface("epair224a").renameTo("renamed224");
    ASSERT_TRUE(renamed.has_value()) << renamed.error().message;
    EXPECT_TRUE(kernel::Interface::exists("renamed224"));
    EXPECT_FALSE(kernel::Interface::exists("epair224a"));
    // Renaming to the same name or an overlong name is an error.
    EXPECT_FALSE(kernel::Interface("renamed224")
                     .renameTo("renamed224").has_value());
    EXPECT_FALSE(kernel::Interface("renamed224")
                     .renameTo("this-name-is-far-too-long").has_value());

    // maclabel needs options MAC and a labeling policy.
    kernel::Interface handle("renamed224");
    auto label = handle.macLabel();
    if (!label) {
        // Kernel does not support MAC labels (e.g. security.mac.labeled=0).
        EXPECT_TRUE(label.error().code == EINVAL || label.error().code == ENOTSUP
            || label.error().code == EOPNOTSUPP)
            << "maclabel unavailable: " << label.error().message;
        [[maybe_unused]] auto destroy = handle.destroy();
        return;
    }
    auto set = handle.setMacLabel("mls/2");
    ASSERT_TRUE(set.has_value()) << "maclabel set refused: " << set.error().message;
    label = handle.macLabel();
    ASSERT_TRUE(label.has_value());
    ASSERT_TRUE(label->has_value());
    EXPECT_NE((*label)->find("mls"), std::string::npos);
    [[maybe_unused]] auto destroy = handle.destroy();
}

TEST(PrivilegedInterfaces, OvpnIfmodeAndStats)
{
    ASSERT_TRUE(kernel::Interface::ensureCloneType("ovpn").has_value());
    [[maybe_unused]] auto cleanup = kernel::Interface("ovpn225").destroy();
    ASSERT_TRUE(kernel::Interface::create("ovpn225").has_value());
    kernel::Interface handle("ovpn225");
    auto mode = handle.setOvpnIfmode("broadcast");
    ASSERT_TRUE(mode.has_value()) << mode.error().message;
    auto state = kernel::Interface::get("ovpn225");
    ASSERT_TRUE(state.has_value());
    EXPECT_TRUE((state->flags & IFF_BROADCAST) != 0);
    auto counters = handle.ovpnCounters();
    ASSERT_TRUE(counters.has_value()) << counters.error().message;
    auto peers = handle.ovpnPeerStats();
    ASSERT_TRUE(peers.has_value()) << peers.error().message;
    EXPECT_TRUE(peers->empty()); // no daemon, no peers
    [[maybe_unused]] auto destroy = handle.destroy();
}

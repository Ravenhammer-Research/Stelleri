#include "core/SchemaContext.hpp"
#include "kernel/Interface.hpp"
#include "plugins/InterfacesPlugin.hpp"

#include <gtest/gtest.h>
#include <libyang-cpp/Context.hpp>
#include <libyang-cpp/Enum.hpp>

#include <net/if.h>
#include <unistd.h>

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <optional>
#include <string>
#include <utility>
#include <vector>

using namespace stelleri;

namespace {

bool privileged()
{
    return std::getenv("STELLERI_PRIVILEGED_TESTS") && ::geteuid() == 0;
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
    if (!privileged()) {
        GTEST_SKIP() << "set STELLERI_PRIVILEGED_TESTS=1 and run as root";
    }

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
    if (name.empty()) {
        GTEST_SKIP() << "no interface with media";
    }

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
    if (!privileged()) {
        GTEST_SKIP() << "set STELLERI_PRIVILEGED_TESTS=1 and run as root";
    }
    const auto parent = firstUpInterface();
    if (parent.empty()) {
        GTEST_SKIP() << "no suitable parent interface";
    }

    const std::string name = "vlan4093";
    [[maybe_unused]] auto unused_1 =kernel::Interface(name).destroy();

    auto created = kernel::Interface::create(name);
    ASSERT_TRUE(created.has_value()) << created.error().message;
    auto vlan = kernel::Interface(name).setVlan(parent, 4093);
    ASSERT_TRUE(vlan.has_value()) << vlan.error().message;

    SchemaContext schema(STELLERI_YANG_DIR);
    const std::string base =
        "/ietf-network-instance:network-instances/network-instance[name='red']";
    const std::string iface = base
        + "/vrf-root/ietf-interfaces:interfaces/interface[name='vlan4093']";
    auto candidate = build(schema, {
        {base + "/stelleri-network-instance:fib", "10"},
        {iface + "/type", "iana-if-type:l2vlan"},
        {iface + "/stelleri-interfaces:clone-type", "vlan"},
        {iface + "/stelleri-interfaces:parent-interface", parent},
        {iface + "/stelleri-interfaces:vlan-id", "4093"},
        {iface + "/description", "mounted"},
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
    if (!privileged()) {
        GTEST_SKIP() << "set STELLERI_PRIVILEGED_TESTS=1 and run as root";
    }
    [[maybe_unused]] auto cleanupBridge = kernel::Interface("bridge201").destroy();
    [[maybe_unused]] auto cleanupEpair = kernel::Interface("epair202a").destroy();
    ASSERT_TRUE(kernel::Interface::create("epair202").has_value());
    SchemaContext schema(STELLERI_YANG_DIR);
    const std::string iface =
        "/ietf-interfaces:interfaces/interface[name='bridge201']";
    auto candidate = build(schema, {
        {iface + "/type", "iana-if-type:bridge"},
        {iface + "/stelleri-interfaces:clone-type", "bridge"},
    });
    if (!candidate) {
        GTEST_SKIP() << "member-interfaces augment not in schema yet";
    }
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
    if (!privileged()) {
        GTEST_SKIP() << "set STELLERI_PRIVILEGED_TESTS=1 and run as root";
    }
    [[maybe_unused]] auto cleanup = kernel::Interface("epair203a").destroy();
    ASSERT_TRUE(kernel::Interface::create("epair203").has_value());
    const auto before = kernel::Interface::get("epair203a");
    ASSERT_TRUE(before.has_value());

    SchemaContext schema(STELLERI_YANG_DIR);
    const std::string iface =
        "/ietf-interfaces:interfaces/interface[name='epair203a']";
    auto withMtu = build(schema, {
        {iface + "/type", "stelleri-if-type:epair"},
        {iface + "/stelleri-interfaces:clone-type", "epair"},
        {iface + "/ietf-ip:ipv4/mtu", "1400"},
    });
    auto withoutMtu = build(schema, {
        {iface + "/type", "stelleri-if-type:epair"},
        {iface + "/stelleri-interfaces:clone-type", "epair"},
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

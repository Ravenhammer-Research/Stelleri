#include "core/SchemaContext.hpp"
#include "kernel/Interface.hpp"
#include "plugins/InterfacesPlugin.hpp"

#include <gtest/gtest.h>
#include <libyang-cpp/Context.hpp>
#include <libyang-cpp/Enum.hpp>

#include <net/if.h>
#include <unistd.h>

#include <cstdint>
#include <cstdlib>
#include <string>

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
    const std::string xml = R"(
<network-instances xmlns="urn:ietf:params:xml:ns:yang:ietf-network-instance">
  <network-instance>
    <name>red</name>
    <vrf-root>
      <interfaces xmlns="urn:ietf:params:xml:ns:yang:ietf-interfaces">
        <interface>
          <name>vlan4093</name>
          <type xmlns:ianaift="urn:ietf:params:xml:ns:yang:iana-if-type">ianaift:ethernetCsmacd</type>
          <description>mounted</description>
        </interface>
      </interfaces>
    </vrf-root>
    <fib xmlns="urn:stelleri:params:xml:ns:yang:stelleri">10</fib>
  </network-instance>
</network-instances>)";

    auto candidate = schema.context().parseData(xml,
        libyang::DataFormat::XML,
        libyang::ParseOptions::Strict,
        libyang::ValidationOptions::NoState);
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

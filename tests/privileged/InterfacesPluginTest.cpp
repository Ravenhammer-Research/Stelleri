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

using namespace netrepo;

namespace {

bool privileged()
{
    return std::getenv("NETREPO_PRIVILEGED_TESTS") && ::geteuid() == 0;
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

TEST(PrivilegedInterfaces, MountedInterfaceBindsNetworkInstanceFib)
{
    if (!privileged()) {
        GTEST_SKIP() << "set NETREPO_PRIVILEGED_TESTS=1 and run as root";
    }
    const auto parent = firstUpInterface();
    if (parent.empty()) {
        GTEST_SKIP() << "no suitable parent interface";
    }

    const std::string name = "vlan4093";
    (void)kernel::Interface(name).destroy();

    auto created = kernel::Interface::create(name);
    ASSERT_TRUE(created.has_value()) << created.error().message;
    auto vlan = kernel::Interface(name).setVlan(parent, 4093);
    ASSERT_TRUE(vlan.has_value()) << vlan.error().message;

    SchemaContext schema(NETREPO_YANG_DIR);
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
    <fib xmlns="urn:netrepo:params:xml:ns:yang:netrepo">10</fib>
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

    (void)kernel::Interface(name).destroy();

    EXPECT_TRUE(applied.has_value()) << (applied ? "" : applied.error().message);
    EXPECT_EQ(description, "mounted");
    EXPECT_EQ(fib, 10u);
}

#include "kernel/Interface.hpp"
#include "kernel/Neighbor.hpp"
#include "kernel/Ipfw.hpp"
#include "kernel/Route.hpp"

#include <gtest/gtest.h>

#include <arpa/inet.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/ip_fw.h>

#include <array>
#include <unistd.h>

#include <sys/socket.h>

#include <algorithm>
#include <cstdlib>
#include <cstring>

using namespace stelleri;
using namespace stelleri::kernel;

namespace {

bool privileged()
{
    return std::getenv("STELLERI_PRIVILEGED_TESTS") && ::geteuid() == 0;
}

Address loopback4()
{
    Address address;
    address.family = AF_INET;
    address.prefixLength = 32;
    in_addr parsed{};
    inet_pton(AF_INET, "127.0.0.1", &parsed);
    std::memcpy(address.bytes.data(), &parsed, 4);
    return address;
}

} // namespace

TEST(PrivilegedKernel, InterfaceAddressRoundTrip)
{
    if (!privileged()) {
        GTEST_SKIP() << "set STELLERI_PRIVILEGED_TESTS=1 and run as root";
    }
    Address address;
    address.family = AF_INET;
    address.prefixLength = 32;
    in_addr parsed{};
    inet_pton(AF_INET, "192.0.2.77", &parsed);
    std::memcpy(address.bytes.data(), &parsed, 4);

    Interface loopback("lo0");
    ASSERT_TRUE(loopback.addAddress(address).has_value());
    auto state = Interface::get("lo0");
    ASSERT_TRUE(state.has_value());
    const auto found = std::find(state->addresses.begin(), state->addresses.end(), address);
    EXPECT_NE(found, state->addresses.end());
    EXPECT_TRUE(loopback.removeAddress(address).has_value());
}

TEST(PrivilegedKernel, RouteRoundTrip)
{
    if (!privileged()) {
        GTEST_SKIP() << "set STELLERI_PRIVILEGED_TESTS=1 and run as root";
    }
    auto socket = RouteSocket::open(0);
    ASSERT_TRUE(socket.has_value()) << socket.error().message;

    Route route;
    route.family = AF_INET;
    route.destination.family = AF_INET;
    route.destination.prefixLength = 24;
    in_addr destination{};
    inet_pton(AF_INET, "198.51.100.0", &destination);
    std::memcpy(route.destination.bytes.data(), &destination, 4);
    route.gateway = loopback4();
    route.interface = "lo0";

    ASSERT_TRUE(socket->add(route).has_value());
    EXPECT_TRUE(socket->remove(route).has_value());
}

TEST(PrivilegedKernel, RouteRoundTripInNonZeroFib)
{
    if (!privileged()) {
        GTEST_SKIP() << "set STELLERI_PRIVILEGED_TESTS=1 and run as root";
    }

    const std::string name = "epair200";
    [[maybe_unused]] auto unused_1 =Interface(name + "a").destroy();
    auto created = Interface::create(name);
    ASSERT_TRUE(created.has_value()) << created.error().message;

    Interface a(name + "a");
    auto fibSet = a.setFib(10);
    ASSERT_TRUE(fibSet.has_value()) << fibSet.error().message;
    auto enabled = a.setEnabled(true);
    ASSERT_TRUE(enabled.has_value()) << enabled.error().message;

    Address local{};
    local.family = AF_INET;
    local.prefixLength = 24;
    in_addr localAddr{};
    inet_pton(AF_INET, "198.51.100.1", &localAddr);
    std::memcpy(local.bytes.data(), &localAddr, 4);
    auto addrAdded = a.addAddress(local);
    ASSERT_TRUE(addrAdded.has_value()) << addrAdded.error().message;

    auto socket = RouteSocket::open(10);
    ASSERT_TRUE(socket.has_value()) << socket.error().message;

    Route route;
    route.family = AF_INET;
    route.destination.family = AF_INET;
    route.destination.prefixLength = 32;
    in_addr destination{};
    inet_pton(AF_INET, "203.0.113.55", &destination);
    std::memcpy(route.destination.bytes.data(), &destination, 4);
    Address gateway{};
    gateway.family = AF_INET;
    gateway.prefixLength = 32;
    in_addr gw{};
    inet_pton(AF_INET, "198.51.100.2", &gw);
    std::memcpy(gateway.bytes.data(), &gw, 4);
    route.gateway = gateway;
    route.interface = name + "a";

    auto added = socket->add(route);
    ASSERT_TRUE(added.has_value()) << added.error().message;
    EXPECT_TRUE(socket->remove(route).has_value());

    [[maybe_unused]] auto unused_2 =a.destroy();
}

TEST(PrivilegedKernel, CloneInterfaceRoundTrip)
{
    if (!privileged()) {
        GTEST_SKIP() << "set STELLERI_PRIVILEGED_TESTS=1 and run as root";
    }

    std::string parent;
    auto interfaces = Interface::list();
    if (interfaces.has_value()) {
        for (const auto& state : *interfaces) {
            if (state.name != "lo0" && (state.flags & IFF_UP)) {
                parent = state.name;
                break;
            }
        }
    }
    if (parent.empty()) {
        GTEST_SKIP() << "no suitable parent interface";
    }

    const std::string name = "vlan4094";
    [[maybe_unused]] auto unused_3 =Interface(name).destroy();

    auto created = Interface::create(name);
    ASSERT_TRUE(created.has_value()) << created.error().message;
    Interface vlan(name);
    ASSERT_TRUE(vlan.setVlan(parent, 4094).has_value());
    EXPECT_TRUE(Interface::exists(name));
    EXPECT_TRUE(vlan.destroy().has_value());
}

TEST(PrivilegedKernel, RouteMonitorOpens)
{
    if (!privileged()) {
        GTEST_SKIP() << "set STELLERI_PRIVILEGED_TESTS=1 and run as root";
    }
    auto monitor = RouteMonitor::open(0);
    ASSERT_TRUE(monitor.has_value()) << monitor.error().message;
    auto events = monitor->drain();
    EXPECT_TRUE(events.has_value()) << events.error().message;
}

TEST(PrivilegedKernel, NeighborRoundTrip)
{
    if (!privileged()) {
        GTEST_SKIP() << "set STELLERI_PRIVILEGED_TESTS=1 and run as root";
    }

    std::string interface;
    if (auto interfaces = Interface::list()) {
        for (const auto& state : *interfaces) {
            if (state.name != "lo0" && (state.flags & IFF_UP)) {
                interface = state.name;
                break;
            }
        }
    }
    if (interface.empty()) {
        GTEST_SKIP() << "no suitable interface";
    }

    // Use a TEST-NET-1 alias so the neighbor address has a connected route.
    Address testAddress;
    testAddress.family = AF_INET;
    testAddress.prefixLength = 24;
    in_addr parsed{};
    ASSERT_EQ(inet_pton(AF_INET, "192.0.2.1", &parsed), 1);
    std::memcpy(testAddress.bytes.data(), &parsed, 4);

    auto alias = Interface(interface).addAddress(testAddress);
    ASSERT_TRUE(alias.has_value()) << alias.error().message;

    struct AliasGuard {
        std::string name;
        Address address;
        ~AliasGuard() { [[maybe_unused]] auto unused_4 =Interface(name).removeAddress(address); }
    } aliasGuard{interface, testAddress};

    Address target;
    target.family = AF_INET;
    target.prefixLength = 32;
    ASSERT_EQ(inet_pton(AF_INET, "192.0.2.250", &parsed), 1);
    std::memcpy(target.bytes.data(), &parsed, 4);

    auto socket = NeighborSocket::open();
    ASSERT_TRUE(socket.has_value()) << socket.error().message;

    const std::array<std::uint8_t, 6> mac{0x02, 0x00, 0x00, 0x00, 0x00, 0x42};
    auto added = socket->add(interface, target, mac);
    ASSERT_TRUE(added.has_value()) << added.error().message;

    struct NeighborGuard {
        NeighborSocket* socket;
        std::string name;
        Address address;
        bool active = true;
        ~NeighborGuard()
        {
            if (active) {
                [[maybe_unused]] auto unused_5 =socket->remove(name, address);
            }
        }
    } neighborGuard{&*socket, interface, target};

    bool present = false;
    auto neighbors = socket->list();
    if (neighbors.has_value()) {
        for (const auto& entry : *neighbors) {
            if (entry.ip == target && entry.mac == mac) {
                present = true;
            }
        }
    }
    EXPECT_TRUE(present);

    EXPECT_TRUE(socket->remove(interface, target).has_value());
    neighborGuard.active = false;
}

TEST(PrivilegedKernel, IpfwSetRoundTrip)
{
    if (!privileged()) {
        GTEST_SKIP() << "set STELLERI_PRIVILEGED_TESTS=1 and run as root";
    }
    auto socket = IpfwSocket::open();
    ASSERT_TRUE(socket.has_value()) << socket.error().message;

    IpfwRule rule;
    rule.set = 30;
    rule.action = IpfwAction::Count;
    rule.family = AF_INET;
    auto added = socket->addRule(rule);
    if (!added && added.error().code == ENOPROTOOPT) {
        GTEST_SKIP() << "ipfw kernel module is not loaded";
    }
    ASSERT_TRUE(added.has_value()) << added.error().message;

    auto rules = socket->listRules();
    ASSERT_TRUE(rules.has_value()) << rules.error().message;
    const auto found = std::find_if(rules->begin(), rules->end(), [](const IpfwRuleState& state) {
        return state.set == 30;
    });
    ASSERT_NE(found, rules->end());
    EXPECT_NE(found->number, 65535u);
    ASSERT_GT(found->words.size(), found->actionOffset);
    const auto* action = reinterpret_cast<const ipfw_insn*>(found->words.data() + found->actionOffset);
    EXPECT_EQ(action->opcode, O_COUNT);

    EXPECT_TRUE(socket->deleteSet(30).has_value());
}

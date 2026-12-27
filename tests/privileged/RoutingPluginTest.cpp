#include "core/SchemaContext.hpp"
#include "kernel/Interface.hpp"
#include "kernel/Route.hpp"
#include "plugins/RoutingPlugin.hpp"

#include <gtest/gtest.h>
#include <libyang-cpp/Context.hpp>
#include <libyang-cpp/Enum.hpp>

#include <arpa/inet.h>
#include <sys/socket.h>
#include <net/route.h>
#include <unistd.h>

#include <cstdlib>
#include <optional>
#include <string>

using namespace stelleri;

namespace {

bool privileged()
{
    return std::getenv("STELLERI_PRIVILEGED_TESTS") && ::geteuid() == 0;
}

bool hasRoute(int fib, const char* destination)
{
    auto routes = kernel::RouteSocket::list(fib);
    if (!routes) {
        return false;
    }
    for (const auto& route : *routes) {
        if (route.family != AF_INET || route.destination.prefixLength != 24) {
            continue;
        }
        char text[INET_ADDRSTRLEN] = {};
        ::inet_ntop(AF_INET, route.destination.bytes.data(), text, sizeof(text));
        if (std::string(text) == destination) {
            return true;
        }
    }
    return false;
}

} // namespace

TEST(PrivilegedRouting, AppliesMountedVrfRoute)
{
    if (!privileged()) {
        GTEST_SKIP() << "set STELLERI_PRIVILEGED_TESTS=1 and run as root";
    }

    const std::string ifName = "epair201";
    [[maybe_unused]] auto unused_1 =kernel::Interface(ifName + "a").destroy();
    auto created = kernel::Interface::create(ifName);
    ASSERT_TRUE(created.has_value()) << created.error().message;
    kernel::Interface a(ifName + "a");
    auto setFib = a.setFib(10);
    ASSERT_TRUE(setFib.has_value()) << setFib.error().message;
    auto setEnabled = a.setEnabled(true);
    ASSERT_TRUE(setEnabled.has_value()) << setEnabled.error().message;
    kernel::Address local{};
    local.family = AF_INET;
    local.prefixLength = 24;
    in_addr localAddr{};
    inet_pton(AF_INET, "198.51.100.1", &localAddr);
    std::memcpy(local.bytes.data(), &localAddr, 4);
    auto addAddress = a.addAddress(local);
    ASSERT_TRUE(addAddress.has_value()) << addAddress.error().message;

    SchemaContext schema(STELLERI_YANG_DIR);
    const std::string base =
        "/ietf-network-instance:network-instances/network-instance[name='red']";
    const std::string proto = base
        + "/vrf-root/ietf-routing:routing/control-plane-protocols"
          "/control-plane-protocol[type='ietf-routing:static'][name='static-red']";
    const std::string route = proto
        + "/static-routes/ietf-ipv4-unicast-routing:ipv4"
          "/route[destination-prefix='203.0.113.0/24']";
    std::optional<libyang::DataNode> candidate;
    ASSERT_NO_THROW(candidate = schema.context().newPath(
        base + "/stelleri-network-instance:fib", "10"));
    ASSERT_TRUE(candidate.has_value());
    ASSERT_TRUE(candidate->newPath(
        route + "/next-hop/ietf-ipv4-unicast-routing:next-hop-address",
        "198.51.100.2", libyang::CreationOptions::Update).has_value());
    while (auto parent = candidate->parent()) {
        candidate = *parent;
    }

    RoutingPlugin plugin;
    auto applied = plugin.apply(candidate, std::nullopt);
    ASSERT_TRUE(applied.has_value()) << applied.error().message;

    const bool installed = hasRoute(10, "203.0.113.0");
    auto removed = plugin.apply(std::nullopt, candidate);
    EXPECT_TRUE(removed.has_value()) << removed.error().message;
    EXPECT_TRUE(installed);
    EXPECT_FALSE(hasRoute(10, "203.0.113.0"));

    [[maybe_unused]] auto unused_2 =a.destroy();
}

TEST(PrivilegedRouting, AppliesBlackholeRoute)
{
    if (!privileged()) {
        GTEST_SKIP() << "set STELLERI_PRIVILEGED_TESTS=1 and run as root";
    }

    SchemaContext schema(STELLERI_YANG_DIR);
    auto& ctx = schema.context();
    const std::string protoBase =
        "/ietf-routing:routing/control-plane-protocols/control-plane-protocol"
        "[type='ietf-routing:static'][name='static1']";
    const std::string routeBase = protoBase
        + "/static-routes/ietf-ipv4-unicast-routing:ipv4"
          "/route[destination-prefix='198.51.100.0/24']";
    // One newPath to the deepest leaf creates the whole ancestor chain,
    // including every list key predicate (type, name, destination-prefix).
    std::optional<libyang::DataNode> candidate;
    ASSERT_NO_THROW(candidate = ctx.newPath(
        routeBase + "/next-hop/special-next-hop", "blackhole"));
    ASSERT_TRUE(candidate.has_value());
    while (auto parent = candidate->parent()) {
        candidate = *parent;
    }

    RoutingPlugin plugin;
    auto applied = plugin.apply(candidate, std::nullopt);
    ASSERT_TRUE(applied.has_value()) << applied.error().message;

    bool blackhole = false;
    if (auto routes = kernel::RouteSocket::list(0)) {
        for (const auto& route : *routes) {
            char text[INET_ADDRSTRLEN] = {};
            ::inet_ntop(AF_INET, route.destination.bytes.data(), text, sizeof(text));
            if (route.family == AF_INET && route.destination.prefixLength == 24
                && std::string(text) == "198.51.100.0") {
                blackhole = (route.flags & RTF_BLACKHOLE) != 0;
            }
        }
    }
    EXPECT_TRUE(blackhole);

    auto removed = plugin.apply(std::nullopt, candidate);
    EXPECT_TRUE(removed.has_value()) << removed.error().message;
    EXPECT_FALSE(hasRoute(0, "198.51.100.0"));
}

TEST(PrivilegedRouting, AppliesIpv6Route)
{
    if (!privileged()) {
        GTEST_SKIP() << "set STELLERI_PRIVILEGED_TESTS=1 and run as root";
    }
    SchemaContext schema(STELLERI_YANG_DIR);
    const std::string route =
        "/ietf-routing:routing/control-plane-protocols"
        "/control-plane-protocol[type='ietf-routing:static'][name='static6']"
        "/static-routes/ietf-ipv6-unicast-routing:ipv6"
        "/route[destination-prefix='2001:db8:ffff::/48']";
    std::optional<libyang::DataNode> candidate;
    ASSERT_NO_THROW(candidate = schema.context().newPath(
        route + "/next-hop/special-next-hop", "blackhole"));
    ASSERT_TRUE(candidate.has_value());
    while (auto parent = candidate->parent()) {
        candidate = *parent;
    }
    RoutingPlugin plugin;
    auto applied = plugin.apply(candidate, std::nullopt);
    ASSERT_TRUE(applied.has_value()) << applied.error().message;
    bool found = false;
    if (auto routes = kernel::RouteSocket::list(0)) {
        for (const auto& entry : *routes) {
            if (entry.family == AF_INET6
                && entry.destination.prefixLength == 48
                && (entry.flags & RTF_BLACKHOLE) != 0) {
                found = true;
            }
        }
    }
    EXPECT_TRUE(found);
    auto removed = plugin.apply(std::nullopt, candidate);
    EXPECT_TRUE(removed.has_value()) << removed.error().message;
}

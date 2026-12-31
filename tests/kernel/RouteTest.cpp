#include "kernel/Route.hpp"

#include <format>
#include <gtest/gtest.h>

#include <sys/socket.h>

using namespace stelleri::kernel;

TEST(Route, ListsFibZero)
{
    auto routes = RouteSocket::list(0);
    ASSERT_TRUE(routes.has_value()) << routes.error().message;
    ASSERT_FALSE(routes->empty());

    bool sawLoopback = false;
    for (const auto& route : *routes) {
        EXPECT_TRUE(route.family == AF_INET || route.family == AF_INET6);
        EXPECT_LE(route.destination.prefixLength, route.family == AF_INET ? 32 : 128);
        if (route.interface == "lo0") {
            sawLoopback = true;
        }
    }
    EXPECT_TRUE(sawLoopback);
}

TEST(FibAlgoList, ParsesSysctlValue)
{
    EXPECT_EQ(parseFibAlgoList("radix, bsearch, radix_lockless"),
        (std::vector<std::string>{"radix", "bsearch", "radix_lockless"}));
    EXPECT_EQ(parseFibAlgoList("radix"),
        (std::vector<std::string>{"radix"}));
    EXPECT_TRUE(parseFibAlgoList("").empty());
    EXPECT_EQ(parseFibAlgoList(" radix ,, dxr "),
        (std::vector<std::string>{"radix", "dxr"}));
}

#include "kernel/Neighbor.hpp"

#include <netlink/route/neigh.h>

TEST(NeighborState, Names)
{
    EXPECT_EQ(neighborStateName(NUD_INCOMPLETE, false),
        std::optional<std::string>("incomplete"));
    EXPECT_EQ(neighborStateName(NUD_REACHABLE, true),
        std::optional<std::string>("reachable"));
    EXPECT_EQ(neighborStateName(NUD_STALE, true),
        std::optional<std::string>("stale"));
    EXPECT_EQ(neighborStateName(NUD_DELAY, true),
        std::optional<std::string>("delay"));
    EXPECT_EQ(neighborStateName(NUD_PROBE, true),
        std::optional<std::string>("probe"));
    EXPECT_EQ(neighborStateName(NUD_PERMANENT, true),
        std::optional<std::string>("reachable"));
    EXPECT_FALSE(neighborStateName(0xffff, true).has_value());
}

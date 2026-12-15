#include "kernel/Route.hpp"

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

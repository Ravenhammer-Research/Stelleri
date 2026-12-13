#include "kernel/Interface.hpp"

#include <gtest/gtest.h>

#include <sys/socket.h>

#include <algorithm>

using namespace netrepo;
using namespace netrepo::kernel;

TEST(Interface, GetLoopback)
{
    auto state = Interface::get("lo0");
    ASSERT_TRUE(state.has_value()) << state.error().message;
    EXPECT_EQ(state->name, "lo0");
    EXPECT_TRUE(state->enabled());
    EXPECT_GT(state->mtu, 0u);
    EXPECT_FALSE(state->addresses.empty());
}

TEST(Interface, ListContainsLoopback)
{
    auto interfaces = Interface::list();
    ASSERT_TRUE(interfaces.has_value()) << interfaces.error().message;
    const auto it = std::find_if(interfaces->begin(), interfaces->end(), [](const InterfaceState& state) {
        return state.name == "lo0";
    });
    EXPECT_NE(it, interfaces->end());
}

TEST(Interface, FormatAddress)
{
    Address v4;
    v4.family = AF_INET;
    v4.prefixLength = 24;
    v4.bytes[0] = 192;
    v4.bytes[1] = 0;
    v4.bytes[2] = 2;
    v4.bytes[3] = 1;
    EXPECT_EQ(formatAddress(v4), "192.0.2.1/24");

    Address v6;
    v6.family = AF_INET6;
    v6.prefixLength = 64;
    v6.bytes[0] = 0x20;
    v6.bytes[1] = 0x01;
    v6.bytes[2] = 0x0d;
    v6.bytes[3] = 0xb8;
    EXPECT_EQ(formatAddress(v6), "2001:db8::/64");
}

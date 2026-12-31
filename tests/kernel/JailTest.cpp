#include "kernel/Jail.hpp"

#include <format>
#include <gtest/gtest.h>

using namespace stelleri;

// Pure helpers only: no jail syscalls, no root, no VIMAGE kernel.
// Jail lifecycle is deliberately absent from the wrapper (sparverius
// supervises jails), so there is nothing here that creates one.

TEST(JailName, Valid)
{
    EXPECT_TRUE(kernel::validJailName("web"));
    EXPECT_TRUE(kernel::validJailName("web-1_2"));
    EXPECT_TRUE(kernel::validJailName(std::string(64, 'a')));
}

TEST(JailName, Invalid)
{
    EXPECT_FALSE(kernel::validJailName(""));
    // A dot is a hierarchical child-jail name, not a top-level binding.
    EXPECT_FALSE(kernel::validJailName("parent.child"));
    EXPECT_FALSE(kernel::validJailName("a/b"));
    EXPECT_FALSE(kernel::validJailName("a b"));
    EXPECT_FALSE(kernel::validJailName("a\tb"));
    EXPECT_FALSE(kernel::validJailName(std::string(65, 'a')));
}

TEST(EpairPairName, Valid)
{
    EXPECT_TRUE(kernel::validEpairPairName("epair0"));
    EXPECT_TRUE(kernel::validEpairPairName("epair12"));
}

TEST(EpairPairName, Invalid)
{
    EXPECT_FALSE(kernel::validEpairPairName(""));
    EXPECT_FALSE(kernel::validEpairPairName("epair"));
    // The ends are not pair names.
    EXPECT_FALSE(kernel::validEpairPairName("epair0a"));
    EXPECT_FALSE(kernel::validEpairPairName("epair0b"));
    EXPECT_FALSE(kernel::validEpairPairName("epairx"));
    EXPECT_FALSE(kernel::validEpairPairName("vlan0"));
    // Ends must fit IFNAMSIZ: epair + 10 digits leaves no room.
    EXPECT_FALSE(kernel::validEpairPairName("epair1234567890"));
}

TEST(EpairEnds, Derived)
{
    auto ends = kernel::epairEnds("epair0");
    ASSERT_TRUE(ends.has_value());
    EXPECT_EQ(ends->first, "epair0a");
    EXPECT_EQ(ends->second, "epair0b");

    ends = kernel::epairEnds("epair7");
    ASSERT_TRUE(ends.has_value());
    EXPECT_EQ(ends->first, "epair7a");
    EXPECT_EQ(ends->second, "epair7b");
}

TEST(EpairEnds, InvalidName)
{
    EXPECT_FALSE(kernel::epairEnds("epair0a").has_value());
    EXPECT_FALSE(kernel::epairEnds("igb0").has_value());
    EXPECT_FALSE(kernel::epairEnds("").has_value());
}

#include "client/Lldp.hpp"

#include <format>
#include <gtest/gtest.h>

TEST(Lldp, RecognizesStelleriNeighbors)
{
    EXPECT_TRUE(stelleri::client::looksLikeStelleri("", "Stelleri network configuration daemon"));
    EXPECT_TRUE(stelleri::client::looksLikeStelleri("Stelleri instance", ""));
    EXPECT_FALSE(stelleri::client::looksLikeStelleri("host", "FreeBSD"));
    EXPECT_FALSE(stelleri::client::looksLikeStelleri("", ""));
}

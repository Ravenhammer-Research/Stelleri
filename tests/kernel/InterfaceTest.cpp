#include "kernel/Interface.hpp"

#include <gtest/gtest.h>

#include <net/if.h>
#include <net/if_media.h>
#include <sys/socket.h>

#include <algorithm>
#include <optional>
#include <string>

using namespace stelleri;
using namespace stelleri::kernel;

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

TEST(InterfaceMedia, NamesRoundTrip)
{
    const std::uint32_t word = IFM_ETHER | IFM_1000_T | IFM_FDX;
    EXPECT_EQ(mediaName(word), "1000baseT full-duplex");
    EXPECT_EQ(mediaName(IFM_ETHER | IFM_AUTO), "autoselect");

    auto subtype = parseMediaSubtype("1000baseT");
    ASSERT_TRUE(subtype.has_value());
    EXPECT_EQ(*subtype, static_cast<std::uint32_t>(IFM_1000_T));
    EXPECT_EQ(parseMediaSubtype("AUTOSELECT"), std::optional<std::uint32_t>(IFM_AUTO));

    auto option = parseMediaOption("full-duplex");
    ASSERT_TRUE(option.has_value());
    EXPECT_EQ(*option, static_cast<std::uint32_t>(IFM_FDX));

    EXPECT_FALSE(parseMediaSubtype("full-duplex").has_value());
    EXPECT_FALSE(parseMediaOption("1000baseT").has_value());
    EXPECT_FALSE(parseMediaOption("nonsense").has_value());
}

TEST(InterfaceMedia, ComposeMedia)
{
    const std::uint32_t current = IFM_ETHER | IFM_100_TX | IFM_FDX;

    auto word = composeMedia(current, std::string("1000baseT"), {"full-duplex"});
    ASSERT_TRUE(word.has_value()) << word.error().message;
    EXPECT_EQ(IFM_TYPE(*word), IFM_ETHER);
    EXPECT_EQ(IFM_SUBTYPE(*word), static_cast<std::uint32_t>(IFM_1000_T));
    EXPECT_EQ(IFM_OPTIONS(*word) & IFM_FDX, static_cast<std::uint32_t>(IFM_FDX));

    auto cleared = composeMedia(*word, std::nullopt, {"-full-duplex"});
    ASSERT_TRUE(cleared.has_value()) << cleared.error().message;
    EXPECT_EQ(IFM_OPTIONS(*cleared) & IFM_FDX, 0u);

    EXPECT_FALSE(composeMedia(current, std::string("bogus"), {}).has_value());
    EXPECT_FALSE(composeMedia(current, std::nullopt, {"bogus"}).has_value());
}

TEST(InterfaceCapabilities, Names)
{
    const int caps = IFCAP_RXCSUM | IFCAP_TSO4;
    const auto names = capabilityNames(caps);
    EXPECT_NE(std::find(names.begin(), names.end(), "rxcsum"), names.end());
    EXPECT_NE(std::find(names.begin(), names.end(), "tso4"), names.end());

    EXPECT_EQ(parseCapabilityName("rxcsum"), std::optional<int>(IFCAP_RXCSUM));
    EXPECT_FALSE(parseCapabilityName("bogus").has_value());

    auto changed = applyCapabilityChanges(IFCAP_RXCSUM, IFCAP_RXCSUM | IFCAP_TSO4, {"tso4"});
    ASSERT_TRUE(changed.has_value()) << changed.error().message;
    EXPECT_EQ(*changed, IFCAP_RXCSUM | IFCAP_TSO4);

    auto cleared = applyCapabilityChanges(*changed, IFCAP_RXCSUM | IFCAP_TSO4, {"-rxcsum"});
    ASSERT_TRUE(cleared.has_value()) << cleared.error().message;
    EXPECT_EQ(*cleared, IFCAP_TSO4);

    // Bits the interface does not support are dropped.
    auto unsupported = applyCapabilityChanges(0, IFCAP_RXCSUM, {"tso4"});
    ASSERT_TRUE(unsupported.has_value()) << unsupported.error().message;
    EXPECT_EQ(*unsupported, 0);

    EXPECT_FALSE(applyCapabilityChanges(0, 0, {"bogus"}).has_value());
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

TEST(Interface, LinkLocalAddressesAreScoped)
{
    auto addresses = linkLocalAddresses();
    ASSERT_TRUE(addresses.has_value()) << addresses.error().message;
    EXPECT_FALSE(addresses->empty());
    for (const auto& address : *addresses) {
        EXPECT_EQ(address.rfind("fe80:", 0), 0u) << address;
        EXPECT_NE(address.find('%'), std::string::npos) << address;
    }
}

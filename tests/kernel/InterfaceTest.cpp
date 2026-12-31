#include "kernel/Interface.hpp"

#include <gtest/gtest.h>

#include <net/if.h>
#include <net/if_media.h>
#include <net/if_types.h>
#include <sys/socket.h>

#include <algorithm>
#include <optional>
#include <format>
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

    // Bits the interface does not support are rejected.
    auto unsupported = applyCapabilityChanges(0, IFCAP_RXCSUM, {"tso4"});
    EXPECT_FALSE(unsupported.has_value());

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

TEST(InterfaceCapabilities, FullTableAndNoMasking)
{
    // Every low-32 IFCAP bit has a name; aliases parse.
    EXPECT_EQ(parseCapabilityName("vxlanhwtso"),
        std::optional<int>(IFCAP_VXLAN_HWTSO));
    EXPECT_EQ(parseCapabilityName("tso"), std::optional<int>(IFCAP_TSO));
    EXPECT_EQ(parseCapabilityName("wol"), std::optional<int>(IFCAP_WOL));
    const auto names = capabilityNames(IFCAP_TSO4 | IFCAP_TSO6);
    EXPECT_NE(std::find(names.begin(), names.end(), "tso4"), names.end());
    EXPECT_NE(std::find(names.begin(), names.end(), "tso6"), names.end());
    // Unknown bits are reported, never dropped.
    const auto unknown = capabilityNames(static_cast<int>(1u << 31));
    EXPECT_FALSE(unknown.empty());
    // IFCAP2 names are recognized; the low-32 applier rejects them
    // explicitly (they go through splitCapabilityChanges + NV).
    EXPECT_TRUE(isCap2Name("rxtls4"));
    EXPECT_FALSE(applyCapabilityChanges(0, ~0, {"rxtls4"}).has_value());
    // CANTCHANGE bits cannot be flipped.
    EXPECT_FALSE(applyCapabilityChanges(0, IFCAP_NETMAP, {"netmap"}).has_value());
}

TEST(InterfaceTypes, IanaAndCloneMapping)
{
    EXPECT_EQ(ianaIfType(IFT_ETHER), "ethernetCsmacd");
    EXPECT_EQ(ianaIfType(IFT_L2VLAN), "l2vlan");
    EXPECT_EQ(ianaIfType(0xff), "other"); // never guessed
    EXPECT_EQ(cloneDriverForIanaType("l2vlan"), std::optional<std::string>("vlan"));
    EXPECT_EQ(cloneDriverForIanaType("epair"), std::optional<std::string>("epair"));
    EXPECT_FALSE(cloneDriverForIanaType("tunnel").has_value());
    EXPECT_FALSE(cloneDriverForIanaType("ethernetCsmacd").has_value());
    EXPECT_EQ(ianaTypeForCloneDriver("gif"), std::optional<std::string>("gif"));
    EXPECT_EQ(ianaTypeForCloneDriver("bridge"), std::optional<std::string>("bridge"));
    EXPECT_EQ(stelleriIfType("epair3a"), "epair");
    EXPECT_EQ(stelleriIfType("vlan12"), "vlan");
    EXPECT_EQ(stelleriIfType("em0"), "em");
}

TEST(InterfaceCounters, UnicastIsTotalMinusMulticast)
{
    // ifi_ipackets includes multicast and broadcast; unicast is the
    // remainder, saturating at 0 on inconsistent counters.
    EXPECT_EQ(unicastPackets(100, 30), 70u);
    EXPECT_EQ(unicastPackets(30, 30), 0u);
    EXPECT_EQ(unicastPackets(10, 30), 0u);
    EXPECT_EQ(unicastPackets(0, 0), 0u);
}

TEST(InterfaceTypes, AllCloneDrivers)
{
    // Every FreeBSD clone driver maps to a type identity and back.
    EXPECT_EQ(cloneDriverForIanaType("bridge"), std::optional<std::string>("bridge"));
    EXPECT_EQ(cloneDriverForIanaType("ieee8023adLag"), std::optional<std::string>("lagg"));
    EXPECT_EQ(cloneDriverForIanaType("softwareLoopback"), std::optional<std::string>("lo"));
    EXPECT_EQ(cloneDriverForIanaType("sixToFour"), std::optional<std::string>("stf"));
    for (const char* driver : {"epair", "tap", "tun", "gif", "gre", "vxlan",
             "geneve", "wg", "ovpn", "me", "disc", "enc", "faith", "pflog",
             "pfsync"}) {
        EXPECT_TRUE(isStelleriIfType(driver)) << driver;
        EXPECT_EQ(cloneDriverForIanaType(driver),
            std::optional<std::string>(driver)) << driver;
        EXPECT_EQ(ianaTypeForCloneDriver(driver),
            std::optional<std::string>(driver)) << driver;
    }
    EXPECT_EQ(ianaTypeForCloneDriver("stf"), std::optional<std::string>("sixToFour"));
    EXPECT_EQ(ianaTypeForCloneDriver("wlan"), std::optional<std::string>("ieee80211"));
    // Not clone types: carp is vhids on an interface, pppoe/sppp have
    // no FreeBSD if_clone cloner, ieee8021dBridge is not an
    // iana-if-type identity.
    EXPECT_FALSE(isStelleriIfType("carp"));
    EXPECT_FALSE(cloneDriverForIanaType("ieee8021dBridge").has_value());
    EXPECT_FALSE(ianaTypeForCloneDriver("carp").has_value());
    EXPECT_FALSE(ianaTypeForCloneDriver("pppoe").has_value());
    EXPECT_FALSE(ianaTypeForCloneDriver("sppp").has_value());
    EXPECT_FALSE(cloneDriverForIanaType("ieee80211").has_value());
}

TEST(InterfaceTypes, EpairPeer)
{
    EXPECT_EQ(epairPeer("epair0a"), std::optional<std::string>("epair0b"));
    EXPECT_EQ(epairPeer("epair12b"), std::optional<std::string>("epair12a"));
    EXPECT_FALSE(epairPeer("epair0").has_value());
    EXPECT_FALSE(epairPeer("em0").has_value());
    EXPECT_FALSE(epairPeer("epairxa").has_value());
}

TEST(InterfaceFlags, Names)
{
    const auto names = interfaceFlagNames();
    for (const char* flag : {"arp", "allmulti", "promisc", "debug",
             "link0", "link1", "link2", "pointopoint", "broadcast"}) {
        EXPECT_NE(std::find(names.begin(), names.end(), flag), names.end())
            << flag;
    }
    // arp is inverted: on when IFF_NOARP is clear.
    const auto on = interfaceFlagsOn(IFF_UP | IFF_BROADCAST | IFF_MULTICAST);
    EXPECT_NE(std::find(on.begin(), on.end(), "arp"), on.end());
    const auto noArp = interfaceFlagsOn(IFF_NOARP);
    EXPECT_EQ(std::find(noArp.begin(), noArp.end(), "arp"), noArp.end());
    const auto memberFlags = bridgeMemberFlagNames();
    for (const char* flag : {"discover", "learn", "sticky", "private",
             "stp", "edge", "ptp", "qinq", "span"}) {
        EXPECT_NE(std::find(memberFlags.begin(), memberFlags.end(), flag),
            memberFlags.end()) << flag;
    }
}

TEST(InterfaceMedia, InstancePreservedAndSet)
{
    const std::uint32_t current =
        IFM_ETHER | IFM_100_TX | IFM_FDX | (3u << IFM_ISHIFT);
    EXPECT_EQ(mediaInstance(current), 3);
    // Subtype change preserves the instance (ifconfig setmedia).
    auto word = composeMedia(current, std::string("1000baseT"), {});
    ASSERT_TRUE(word.has_value()) << word.error().message;
    EXPECT_EQ(mediaInstance(*word), 3);
    // Explicit instance replaces it; out of range is an error.
    auto moved = composeMedia(current, std::nullopt, {},
        std::optional<std::uint8_t>(5));
    ASSERT_TRUE(moved.has_value()) << moved.error().message;
    EXPECT_EQ(mediaInstance(*moved), 5);
    EXPECT_FALSE(composeMedia(current, std::nullopt, {},
        std::optional<std::uint8_t>(16)).has_value());
}

TEST(InterfaceAddress, Eui64AndMulticast)
{
    Address prefix;
    prefix.family = AF_INET6;
    prefix.prefixLength = 64;
    prefix.bytes[0] = 0x20;
    prefix.bytes[1] = 0x01;
    prefix.bytes[2] = 0x0d;
    prefix.bytes[3] = 0xb8;
    const std::array<std::uint8_t, 6> mac = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55};
    const auto address = eui64Address(prefix, mac);
    EXPECT_EQ(formatAddress(address), "2001:db8::211:22ff:fe33:4455/64");

    Address group4;
    group4.family = AF_INET;
    group4.bytes[0] = 239;
    EXPECT_TRUE(isMulticastAddress(group4));
    group4.bytes[0] = 192;
    EXPECT_FALSE(isMulticastAddress(group4));
    Address group6;
    group6.family = AF_INET6;
    group6.bytes[0] = 0xff;
    EXPECT_TRUE(isMulticastAddress(group6));
}

TEST(InterfaceCapabilities, TxtlsRtlmtSpelling)
{
    // ifconfig(8) spells it txtlsrtlmt; the table name is txtls_rtlmt.
    EXPECT_EQ(parseCapabilityName("txtlsrtlmt"),
        std::optional<int>(IFCAP_TXTLS_RTLMT));
    EXPECT_EQ(parseCapabilityName("txtls_rtlmt"),
        std::optional<int>(IFCAP_TXTLS_RTLMT));
    // Geneve hardware caps are IFCAP2, not low-32 bits.
    EXPECT_TRUE(isCap2Name("genevehwcsum"));
    EXPECT_FALSE(applyCapabilityChanges(0, ~0, {"genevehwtso"}).has_value());
}

TEST(InterfaceCapabilities, Cap2SplitAndNames)
{
    // Canonical <-> kernel nvlist names (net/if_strings.h).
    EXPECT_EQ(cap2CanonicalName("RXTLS4"), std::optional<std::string>("rxtls4"));
    EXPECT_EQ(cap2CanonicalName("IPSEC"),
        std::optional<std::string>("ipsec_offload"));
    EXPECT_EQ(cap2CanonicalName("geneve_hwcsum"),
        std::optional<std::string>("genevehwcsum"));
    EXPECT_EQ(cap2KernelName("ipsec_offload"),
        std::optional<std::string>("IPSEC"));
    EXPECT_EQ(cap2KernelName("genevehwtso"),
        std::optional<std::string>("GENEVE_HWTSO"));
    EXPECT_FALSE(cap2CanonicalName("rxcsum").has_value());
    EXPECT_FALSE(cap2CanonicalName("rxtls").has_value()); // expands, below
    EXPECT_TRUE(isCap2Name("rxtls"));
    EXPECT_FALSE(isCap2Name("rxcsum"));

    auto split = splitCapabilityChanges(
        {"rxcsum", "-tso4", "rxtls", "-ipsec_offload", "genevehwcsum"});
    ASSERT_TRUE(split.has_value()) << split.error().message;
    EXPECT_EQ(split->first, (std::vector<std::string>{"rxcsum", "-tso4"}));
    EXPECT_EQ(split->second,
        (std::vector<std::pair<std::string, bool>>{
            {"rxtls4", true}, {"rxtls6", true},
            {"ipsec_offload", false}, {"genevehwcsum", true}}));

    auto cleared = splitCapabilityChanges({"-rxtls"});
    ASSERT_TRUE(cleared.has_value());
    EXPECT_TRUE(cleared->first.empty());
    EXPECT_EQ(cleared->second,
        (std::vector<std::pair<std::string, bool>>{
            {"rxtls4", false}, {"rxtls6", false}}));
}

TEST(InterfaceWg, Base64Keys)
{
    // 32 zero bytes, as wg(8) prints an empty key.
    const std::array<std::uint8_t, 32> zero{};
    EXPECT_EQ(base64Encode(zero.data(), zero.size()),
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
    auto decoded = base64Decode(
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
    ASSERT_TRUE(decoded.has_value()) << decoded.error().message;
    EXPECT_EQ(decoded->size(), 32u);
    EXPECT_TRUE(std::all_of(decoded->begin(), decoded->end(),
        [](std::uint8_t byte) { return byte == 0; }));

    std::array<std::uint8_t, 32> key{};
    for (std::size_t i = 0; i < key.size(); ++i) {
        key[i] = static_cast<std::uint8_t>(i * 7 + 1);
    }
    auto roundTrip = base64Decode(base64Encode(key.data(), key.size()));
    ASSERT_TRUE(roundTrip.has_value());
    ASSERT_EQ(roundTrip->size(), key.size());
    EXPECT_TRUE(std::equal(roundTrip->begin(), roundTrip->end(), key.begin()));

    EXPECT_FALSE(base64Decode("not base64!").has_value());
    EXPECT_FALSE(base64Decode("AAA").has_value()); // bad length
    EXPECT_FALSE(base64Decode("A=AA").has_value()); // bad padding
    EXPECT_FALSE(base64Decode("").has_value());
}

TEST(InterfaceMedia, PerTypeOptionsAndAliases)
{
    // Shared/ethernet options keep working.
    EXPECT_TRUE(parseMediaOption("full-duplex").has_value());
    // Unknown names stay unknown across every table.
    EXPECT_FALSE(parseMediaOption("nonsense-option").has_value());
    EXPECT_FALSE(parseMediaSubtype("nonsense-media").has_value());
#ifdef IFM_SUBTYPE_IEEE80211_MODE_DESCRIPTIONS
    // 802.11 modes are media options in ifconfig notation.
    EXPECT_TRUE(parseMediaOption("hostap").has_value());
    EXPECT_TRUE(parseMediaOption("monitor").has_value());
#endif
    // Alias tables are consulted by parseMediaSubtype(); the exact
    // spellings are header-defined, so no spelling is asserted here.
}

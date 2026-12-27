#include "kernel/Interface.hpp"

#include "kernel/UniqueFd.hpp"

#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <net/if_dl.h>
#include <net/if_media.h>
#include <netinet/in.h>
#include <netinet6/in6_var.h>
#include <net/ethernet.h>
#include <net/if_bridgevar.h>
#include <net/if_gif.h>
#include <net/if_gre.h>
#include <net/if_lagg.h>
#include <net/if_pfsync.h>
#include <net/if_geneve.h>
#include <net/if_vxlan.h>
#include <netlink/netlink.h>
#include <netlink/netlink_route.h> // ifinfomsg, IFLA_*, RTM_*LINK
#include <stdlib.h>
#include <netinet/ip_carp.h>
#include <net/if_types.h>
#include <net/if_vlan_var.h>
#include <netinet6/nd6.h>
#include <sys/ioctl.h>
#include <sys/sockio.h>
#include <sys/socket.h>

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <iterator>
#include <limits>
#include <map>
#include <sstream>

namespace stelleri::kernel {

namespace {

// Value of ND6_INFINITE_LIFETIME; nd6.h is a kernel header and cannot be
// included from userland.
constexpr std::uint32_t kInfiniteLifetime = 0xffffffffu;

Error errnoError(std::string_view what)
{
    return Error(std::string(what) + ": " + std::strerror(errno), errno);
}

UniqueFd controlSocket(int family)
{
    return UniqueFd(::socket(family, SOCK_DGRAM, 0));
}

void fillName(ifreq& req, const std::string& name)
{
    ::strlcpy(req.ifr_name, name.c_str(), IFNAMSIZ);
}

void fillName(ifaliasreq& req, const std::string& name)
{
    ::strlcpy(req.ifra_name, name.c_str(), IFNAMSIZ);
}

void fillName(in6_aliasreq& req, const std::string& name)
{
    ::strlcpy(req.ifra_name, name.c_str(), IFNAMSIZ);
}

void fillName(in6_ifreq& req, const std::string& name)
{
    ::strlcpy(req.ifr_name, name.c_str(), IFNAMSIZ);
}

in_addr prefixToMask4(std::uint8_t prefix)
{
    in_addr mask{};
    auto* bytes = reinterpret_cast<std::uint8_t*>(&mask);
    for (std::uint8_t i = 0; i < prefix && i < 32; ++i) {
        bytes[i / 8] |= static_cast<std::uint8_t>(0x80u >> (i % 8));
    }
    return mask;
}

in6_addr prefixToMask6(std::uint8_t prefix)
{
    in6_addr mask{};
    for (std::uint8_t i = 0; i < prefix && i < 128; ++i) {
        mask.s6_addr[i / 8] |= static_cast<std::uint8_t>(0x80u >> (i % 8));
    }
    return mask;
}

std::uint8_t maskToPrefix(const std::uint8_t* bytes, std::size_t len)
{
    std::uint8_t prefix = 0;
    for (std::size_t i = 0; i < len; ++i) {
        std::uint8_t value = bytes[i];
        while (value & 0x80u) {
            ++prefix;
            value <<= 1;
        }
        if (value) {
            break;
        }
    }
    return prefix;
}

// The names come from the tables that net/if_media.h defines for ifconfig(8),
// so they stay in sync with the system headers instead of being copied here.
constexpr ifmedia_description kTypeNames[] = IFM_TYPE_DESCRIPTIONS;
constexpr ifmedia_description kSharedSubtypeNames[] = IFM_SUBTYPE_SHARED_DESCRIPTIONS;
constexpr ifmedia_description kEtherSubtypeNames[] = IFM_SUBTYPE_ETHERNET_DESCRIPTIONS;
constexpr ifmedia_description kSharedOptionNames[] = IFM_SHARED_OPTION_DESCRIPTIONS;
constexpr ifmedia_description kEtherOptionNames[] = IFM_SUBTYPE_ETHERNET_OPTION_DESCRIPTIONS;
#ifdef IFM_SUBTYPE_WIFI_DESCRIPTIONS
constexpr ifmedia_description kWifiSubtypeNames[] = IFM_SUBTYPE_WIFI_DESCRIPTIONS;
#endif
#ifdef IFM_SUBTYPE_80211_DESCRIPTIONS
constexpr ifmedia_description kWifiSubtypeNames[] = IFM_SUBTYPE_80211_DESCRIPTIONS;
#endif
#ifdef IFM_SUBTYPE_TOKENRING_DESCRIPTIONS
constexpr ifmedia_description kTokenSubtypeNames[] = IFM_SUBTYPE_TOKENRING_DESCRIPTIONS;
#endif
#ifdef IFM_SUBTYPE_FDDI_DESCRIPTIONS
constexpr ifmedia_description kFddiSubtypeNames[] = IFM_SUBTYPE_FDDI_DESCRIPTIONS;
#endif
#ifdef IFM_SUBTYPE_ATM_DESCRIPTIONS
constexpr ifmedia_description kAtmSubtypeNames[] = IFM_SUBTYPE_ATM_DESCRIPTIONS;
#endif

const char* lookupName(const ifmedia_description* table, std::size_t count, int word)
{
    for (std::size_t i = 0; i < count; ++i) {
        if (table[i].ifmt_string && table[i].ifmt_word == word) {
            return table[i].ifmt_string;
        }
    }
    return nullptr;
}

std::optional<int> lookupWord(const ifmedia_description* table, std::size_t count,
    const std::string& name)
{
    for (std::size_t i = 0; i < count; ++i) {
        if (table[i].ifmt_string && ::strcasecmp(table[i].ifmt_string, name.c_str()) == 0) {
            return table[i].ifmt_word;
        }
    }
    return std::nullopt;
}

struct CapabilityName {
    const char* name;
    int bit;
};

constexpr CapabilityName kCapabilityNames[] = {
    {"rxcsum", IFCAP_RXCSUM},
    {"txcsum", IFCAP_TXCSUM},
    {"netcons", IFCAP_NETCONS},
    {"vlanmtu", IFCAP_VLAN_MTU},
    {"vlanhwtag", IFCAP_VLAN_HWTAGGING},
    {"jumbomtu", IFCAP_JUMBO_MTU},
    {"polling", IFCAP_POLLING},
    {"vlanhwcsum", IFCAP_VLAN_HWCSUM},
    {"tso4", IFCAP_TSO4},
    {"tso6", IFCAP_TSO6},
    {"lro", IFCAP_LRO},
    {"wol_ucast", IFCAP_WOL_UCAST},
    {"wol_mcast", IFCAP_WOL_MCAST},
    {"wol_magic", IFCAP_WOL_MAGIC},
    {"toe4", IFCAP_TOE4},
    {"toe6", IFCAP_TOE6},
    {"vlanhwfilter", IFCAP_VLAN_HWFILTER},
    {"nv", IFCAP_NV},
    {"vlanhwtso", IFCAP_VLAN_HWTSO},
    {"linkstate", IFCAP_LINKSTATE},
    {"netmap", IFCAP_NETMAP},
    {"rxcsum6", IFCAP_RXCSUM_IPV6},
    {"txcsum6", IFCAP_TXCSUM_IPV6},
    {"hwstats", IFCAP_HWSTATS},
    {"txrtlmt", IFCAP_TXRTLMT},
    {"hwrxtstmp", IFCAP_HWRXTSTMP},
    {"mextpg", IFCAP_MEXTPG},
    {"txtls4", IFCAP_TXTLS4},
    {"txtls6", IFCAP_TXTLS6},
    {"vxlanhwcsum", IFCAP_VXLAN_HWCSUM},
    {"vxlanhwtso", IFCAP_VXLAN_HWTSO},
    {"txtls_rtlmt", IFCAP_TXTLS_RTLMT},
    // ifconfig(8) aliases for combined bits. These parse but are not
    // reported by capabilityNames() (the individual bits are).
    {"tso", IFCAP_TSO},
    {"wol", IFCAP_WOL},
    {"toe", IFCAP_TOE},
    {"hwcsum", IFCAP_HWCSUM},
    {"hwcsum6", IFCAP_HWCSUM_IPV6},
    {"txtls", IFCAP_TXTLS},
    {"vlan_hwcsum", IFCAP_VLAN_HWCSUM},
    {"vlan_hwtso", IFCAP_VLAN_HWTSO},
    {"vxlan_hwcsum", IFCAP_VXLAN_HWCSUM},
    {"vxlan_hwtso", IFCAP_VXLAN_HWTSO},
    {"txtlsrtlmt", IFCAP_TXTLS_RTLMT}, // ifconfig(8) spelling
};

Address addressFromSockaddr(const sockaddr* sa, const sockaddr* mask)
{
    Address result;
    if (!sa) {
        return result;
    }
    if (sa->sa_family == AF_INET) {
        const auto* sin = reinterpret_cast<const sockaddr_in*>(sa);
        result.family = AF_INET;
        std::memcpy(result.bytes.data(), &sin->sin_addr, 4);
        if (mask && mask->sa_family == AF_INET) {
            result.prefixLength = maskToPrefix(reinterpret_cast<const std::uint8_t*>(&reinterpret_cast<const sockaddr_in*>(mask)->sin_addr), 4);
        }
    } else if (sa->sa_family == AF_INET6) {
        const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(sa);
        result.family = AF_INET6;
        std::memcpy(result.bytes.data(), &sin6->sin6_addr, 16);
        if (mask && mask->sa_family == AF_INET6) {
            result.prefixLength = maskToPrefix(reinterpret_cast<const std::uint8_t*>(&reinterpret_cast<const sockaddr_in6*>(mask)->sin6_addr), 16);
        }
    }
    return result;
}

} // namespace

bool InterfaceState::enabled() const
{
    return (flags & IFF_UP) != 0;
}

std::string formatAddress(const Address& address)
{
    char buffer[INET6_ADDRSTRLEN] = {};
    if (address.family == AF_INET) {
        ::inet_ntop(AF_INET, address.bytes.data(), buffer, sizeof(buffer));
    } else if (address.family == AF_INET6) {
        ::inet_ntop(AF_INET6, address.bytes.data(), buffer, sizeof(buffer));
    }
    return std::string(buffer) + "/" + std::to_string(address.prefixLength);
}

Result<std::vector<std::string>> linkLocalAddresses()
{
    // Interface::get() deliberately omits link-local addresses, so they are
    // read from getifaddrs(3) directly here.
    ifaddrs* ifap = nullptr;
    if (::getifaddrs(&ifap) != 0) {
        return std::unexpected(errnoError("getifaddrs"));
    }
    std::vector<std::string> result;
    for (auto* ifa = ifap; ifa; ifa = ifa->ifa_next) {
        if (!ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_INET6) {
            continue;
        }
        const auto* address = reinterpret_cast<const sockaddr_in6*>(ifa->ifa_addr);
        if (!IN6_IS_ADDR_LINKLOCAL(&address->sin6_addr)) {
            continue;
        }
        char buffer[INET6_ADDRSTRLEN] = {};
        ::inet_ntop(AF_INET6, &address->sin6_addr, buffer, sizeof(buffer));
        result.push_back(std::string(buffer) + "%" + ifa->ifa_name);
    }
    ::freeifaddrs(ifap);
    return result;
}

std::uint64_t unicastPackets(std::uint64_t total, std::uint64_t multicast)
{
    return total >= multicast ? total - multicast : 0;
}

bool MediaState::carrier() const
{
    return (status & IFM_AVALID) != 0;
}

bool MediaState::activeNow() const
{
    return (status & IFM_ACTIVE) != 0;
}

std::string mediaName(std::uint32_t media)
{
    const int type = static_cast<int>(IFM_TYPE(media));
    const int subtype = static_cast<int>(IFM_SUBTYPE(media));

    std::string result;
    if (const char* name = lookupName(kSharedSubtypeNames, std::size(kSharedSubtypeNames), subtype)) {
        result = name;
    } else if (type == IFM_ETHER) {
        if (const char* name = lookupName(kEtherSubtypeNames, std::size(kEtherSubtypeNames), subtype)) {
            result = name;
        }
    }
#if defined(IFM_SUBTYPE_WIFI_DESCRIPTIONS) || defined(IFM_SUBTYPE_80211_DESCRIPTIONS)
    if (result.empty() && type == IFM_IEEE80211) {
        if (const char* name = lookupName(kWifiSubtypeNames, std::size(kWifiSubtypeNames), subtype)) {
            result = name;
        }
    }
#endif
#ifdef IFM_SUBTYPE_TOKENRING_DESCRIPTIONS
    if (result.empty() && type == IFM_TOKEN) {
        if (const char* name = lookupName(kTokenSubtypeNames, std::size(kTokenSubtypeNames), subtype)) {
            result = name;
        }
    }
#endif
#ifdef IFM_SUBTYPE_FDDI_DESCRIPTIONS
    if (result.empty() && type == IFM_FDDI) {
        if (const char* name = lookupName(kFddiSubtypeNames, std::size(kFddiSubtypeNames), subtype)) {
            result = name;
        }
    }
#endif
#ifdef IFM_SUBTYPE_ATM_DESCRIPTIONS
    if (result.empty() && type == IFM_ATM) {
        if (const char* name = lookupName(kAtmSubtypeNames, std::size(kAtmSubtypeNames), subtype)) {
            result = name;
        }
    }
#endif
    if (result.empty()) {
        if (const char* name = lookupName(kTypeNames, std::size(kTypeNames), type)) {
            result = std::string(name) + " ";
        }
        char buffer[32] = {};
        std::snprintf(buffer, sizeof(buffer), "subtype-0x%x", subtype);
        result += buffer;
    }

    // Options are everything that is neither type nor subtype.
    const auto options = media & ~(IFM_NMASK | IFM_TMASK | IFM_ETH_XTYPE);
    auto appendOptions = [&](const ifmedia_description* table, std::size_t count) {
        for (std::size_t i = 0; i < count; ++i) {
            const auto& desc = table[i];
            if (!desc.ifmt_string || !desc.ifmt_word) {
                continue;
            }
            const auto bit = static_cast<std::uint32_t>(desc.ifmt_word);
            if ((options & bit) == bit) {
                result += ' ';
                result += desc.ifmt_string;
            }
        }
    };
    appendOptions(kSharedOptionNames, std::size(kSharedOptionNames));
    if (type == IFM_ETHER) {
        appendOptions(kEtherOptionNames, std::size(kEtherOptionNames));
    }
    return result;
}

std::optional<std::uint32_t> parseMediaSubtype(const std::string& name)
{
    if (auto word = lookupWord(kSharedSubtypeNames, std::size(kSharedSubtypeNames), name)) {
        return static_cast<std::uint32_t>(*word);
    }
    if (auto word = lookupWord(kEtherSubtypeNames, std::size(kEtherSubtypeNames), name)) {
        return static_cast<std::uint32_t>(*word);
    }
#if defined(IFM_SUBTYPE_WIFI_DESCRIPTIONS) || defined(IFM_SUBTYPE_80211_DESCRIPTIONS)
    if (auto word = lookupWord(kWifiSubtypeNames, std::size(kWifiSubtypeNames), name)) {
        return static_cast<std::uint32_t>(*word);
    }
#endif
#ifdef IFM_SUBTYPE_TOKENRING_DESCRIPTIONS
    if (auto word = lookupWord(kTokenSubtypeNames, std::size(kTokenSubtypeNames), name)) {
        return static_cast<std::uint32_t>(*word);
    }
#endif
#ifdef IFM_SUBTYPE_FDDI_DESCRIPTIONS
    if (auto word = lookupWord(kFddiSubtypeNames, std::size(kFddiSubtypeNames), name)) {
        return static_cast<std::uint32_t>(*word);
    }
#endif
#ifdef IFM_SUBTYPE_ATM_DESCRIPTIONS
    if (auto word = lookupWord(kAtmSubtypeNames, std::size(kAtmSubtypeNames), name)) {
        return static_cast<std::uint32_t>(*word);
    }
#endif
    return std::nullopt;
}

std::optional<std::uint32_t> parseMediaOption(const std::string& name)
{
    if (auto word = lookupWord(kSharedOptionNames, std::size(kSharedOptionNames), name)) {
        return static_cast<std::uint32_t>(*word);
    }
    if (auto word = lookupWord(kEtherOptionNames, std::size(kEtherOptionNames), name)) {
        return static_cast<std::uint32_t>(*word);
    }
    return std::nullopt;
}

std::uint8_t mediaInstance(std::uint32_t media)
{
    return static_cast<std::uint8_t>((media & IFM_IMASK) >> IFM_ISHIFT);
}

Address eui64Address(const Address& prefix,
    const std::array<std::uint8_t, 6>& mac)
{
    Address result = prefix;
    result.family = AF_INET6;
    // Modified EUI-64: MAC with FF:FE inserted and the
    // universal/local bit (0x02 of the first octet) inverted.
    result.bytes[8] = static_cast<std::uint8_t>(mac[0] ^ 0x02);
    result.bytes[9] = mac[1];
    result.bytes[10] = mac[2];
    result.bytes[11] = 0xff;
    result.bytes[12] = 0xfe;
    result.bytes[13] = mac[3];
    result.bytes[14] = mac[4];
    result.bytes[15] = mac[5];
    return result;
}

bool isMulticastAddress(const Address& address)
{
    if (address.family == AF_INET) {
        return (address.bytes[0] & 0xf0) == 0xe0;
    }
    if (address.family == AF_INET6) {
        return address.bytes[0] == 0xff;
    }
    return false;
}

Result<std::uint32_t> composeMedia(std::uint32_t current,
    const std::optional<std::string>& subtype,
    const std::vector<std::string>& options)
{
    return composeMedia(current, subtype, options, std::nullopt);
}

Result<std::uint32_t> composeMedia(std::uint32_t current,
    const std::optional<std::string>& subtype,
    const std::vector<std::string>& options,
    const std::optional<std::uint8_t>& instance)
{
    std::uint32_t media = current;
    if (subtype) {
        auto parsed = parseMediaSubtype(*subtype);
        if (!parsed) {
            return fail("unknown media type '" + *subtype + "'");
        }
        // Preserve type and media instance (ifconfig setmedia keeps
        // IFM_IMASK); options are replaced by the subtype word plus
        // the explicit options below.
        media = (media & (IFM_NMASK | IFM_IMASK)) | *parsed;
    }
    if (instance) {
        if (*instance > IFM_INST_MAX) {
            return fail("media instance " + std::to_string(*instance)
                + " out of range (0.." + std::to_string(IFM_INST_MAX) + ")");
        }
        media = (media & ~static_cast<std::uint32_t>(IFM_IMASK))
            | (static_cast<std::uint32_t>(*instance) << IFM_ISHIFT);
    }
    for (const auto& option : options) {
        const bool clear = !option.empty() && option.front() == '-';
        const std::string name = clear ? option.substr(1) : option;
        auto parsed = parseMediaOption(name);
        if (!parsed) {
            return fail("unknown media option '" + name + "'");
        }
        if (clear) {
            media &= ~*parsed;
        } else {
            media |= *parsed;
        }
    }
    return media;
}

Result<int> applyCapabilityChanges(int enabled, int supported,
    const std::vector<std::string>& changes)
{
    for (const auto& change : changes) {
        const bool clear = !change.empty() && change.front() == '-';
        const std::string name = clear ? change.substr(1) : change;
        auto bit = parseCapabilityName(name);
        if (!bit) {
            if (isCap2Name(name)) {
                return fail("capability '" + name + "' is an IFCAP2 capability "
                            "(SIOCGIFCAPNV/SIOCSIFCAPNV only) and is not supported");
            }
            return fail("unknown capability '" + name + "'");
        }
        if ((*bit & IFCAP_CANTCHANGE) != 0
            && ((enabled & *bit) != 0) != !clear) {
            return fail("capability '" + name + "' cannot be changed (IFCAP_CANTCHANGE)");
        }
        if ((*bit & supported) != *bit) {
            return fail("capability '" + name + "' is not supported by this interface");
        }
        if (clear) {
            enabled &= ~*bit;
        } else {
            enabled |= *bit;
        }
    }
    return enabled;
}

std::vector<std::string> capabilityNames(int capabilities)
{
    std::vector<std::string> result;
    int reported = 0;
    for (const auto& entry : kCapabilityNames) {
        // Skip combined-bit aliases; their individual bits are reported.
        if ((entry.bit & (entry.bit - 1)) != 0) {
            continue;
        }
        if ((capabilities & entry.bit) == entry.bit) {
            result.emplace_back(entry.name);
            reported |= entry.bit;
        }
    }
    // Never silently drop a bit the table does not know.
    const int unknown = capabilities & ~reported;
    for (int bit = 0; bit < 32; ++bit) {
        if (unknown & static_cast<int>(1u << bit)) {
            result.push_back("cap-" + std::to_string(bit));
        }
    }
    return result;
}

bool isCap2Name(const std::string& name)
{
    for (const char* cap2 : {"rxtls4", "rxtls6", "ipsec_offload",
             "geneve_hwcsum", "geneve_hwtso", "genevehwcsum", "genevehwtso"}) {
        if (::strcasecmp(cap2, name.c_str()) == 0) {
            return true;
        }
    }
    return false;
}

std::optional<int> parseCapabilityName(const std::string& name)
{
    for (const auto& entry : kCapabilityNames) {
        if (::strcasecmp(entry.name, name.c_str()) == 0) {
            return entry.bit;
        }
    }
    return std::nullopt;
}

Interface::Interface(std::string name)
    : m_name(std::move(name))
{
}

Result<> Interface::setEnabled(bool enabled)
{
    auto fd = controlSocket(AF_INET);
    if (!fd) {
        return fail(errnoError("socket").message, errno);
    }
    ifreq ifr{};
    fillName(ifr, m_name);
    if (::ioctl(fd.get(), SIOCGIFFLAGS, &ifr) < 0) {
        return fail(errnoError("SIOCGIFFLAGS " + m_name).message, errno);
    }
    if (enabled) {
        ifr.ifr_flags = static_cast<short>(ifr.ifr_flags | IFF_UP);
    } else {
        ifr.ifr_flags = static_cast<short>(ifr.ifr_flags & ~IFF_UP);
    }
    if (::ioctl(fd.get(), SIOCSIFFLAGS, &ifr) < 0) {
        return fail(errnoError("SIOCSIFFLAGS " + m_name).message, errno);
    }
    return {};
}

Result<> Interface::setMtu(std::uint32_t mtu)
{
    auto fd = controlSocket(AF_INET);
    if (!fd) {
        return fail(errnoError("socket").message, errno);
    }
    ifreq ifr{};
    fillName(ifr, m_name);
    ifr.ifr_mtu = static_cast<int>(mtu);
    if (::ioctl(fd.get(), SIOCSIFMTU, &ifr) < 0) {
        return fail(errnoError("SIOCSIFMTU " + m_name).message, errno);
    }
    return {};
}

Result<> Interface::setDescription(std::string_view description)
{
    auto fd = controlSocket(AF_INET);
    if (!fd) {
        return fail(errnoError("socket").message, errno);
    }
    ifreq ifr{};
    fillName(ifr, m_name);
    // The kernel expects the buffer length to include the trailing NUL.
    const std::string text(description);
    if (!text.empty()) {
        ifr.ifr_buffer.buffer = const_cast<char*>(text.c_str());
        ifr.ifr_buffer.length = text.size() + 1;
    }
    if (::ioctl(fd.get(), SIOCSIFDESCR, &ifr) < 0) {
        return fail(errnoError("SIOCSIFDESCR " + m_name).message, errno);
    }
    return {};
}

Result<> Interface::setFib(std::uint32_t fib)
{
    auto fd = controlSocket(AF_INET);
    if (!fd) {
        return fail(errnoError("socket").message, errno);
    }
    ifreq ifr{};
    fillName(ifr, m_name);
    ifr.ifr_fib = fib;
    if (::ioctl(fd.get(), SIOCSIFFIB, &ifr) < 0) {
        return fail(errnoError("SIOCSIFFIB " + m_name).message, errno);
    }
    return {};
}

Result<std::uint32_t> Interface::getFib() const
{
    auto fd = controlSocket(AF_INET);
    if (!fd) {
        return std::unexpected(errnoError("socket"));
    }
    ifreq ifr{};
    fillName(ifr, m_name);
    if (::ioctl(fd.get(), SIOCGIFFIB, &ifr) < 0) {
        return std::unexpected(errnoError("SIOCGIFFIB " + m_name));
    }
    return ifr.ifr_fib;
}

Result<MediaState> Interface::getMedia() const
{
    auto fd = controlSocket(AF_INET);
    if (!fd) {
        return std::unexpected(errnoError("socket"));
    }

    ifmediareq request{};
    ::strlcpy(request.ifm_name, m_name.c_str(), IFNAMSIZ);
    if (::ioctl(fd.get(), SIOCGIFMEDIA, &request) < 0) {
        return std::unexpected(errnoError("SIOCGIFMEDIA " + m_name));
    }

    MediaState state;
    state.current = static_cast<std::uint32_t>(request.ifm_current);
    state.active = static_cast<std::uint32_t>(request.ifm_active);
    state.mask = static_cast<std::uint32_t>(request.ifm_mask);
    state.status = request.ifm_status;

    std::vector<int> supported(static_cast<std::size_t>(std::max(request.ifm_count, 0)));
    if (!supported.empty()) {
        request.ifm_ulist = supported.data();
        request.ifm_count = static_cast<int>(supported.size());
        if (::ioctl(fd.get(), SIOCGIFMEDIA, &request) < 0) {
            return std::unexpected(errnoError("SIOCGIFMEDIA " + m_name));
        }
        supported.resize(static_cast<std::size_t>(std::max(request.ifm_count, 0)));
    }
    state.supported.reserve(supported.size());
    for (const int word : supported) {
        state.supported.push_back(static_cast<std::uint32_t>(word));
    }
    return state;
}

Result<> Interface::setMedia(std::uint32_t media)
{
    auto fd = controlSocket(AF_INET);
    if (!fd) {
        return fail(errnoError("socket").message, errno);
    }
    ifreq ifr{};
    fillName(ifr, m_name);
    ifr.ifr_media = static_cast<int>(media);
    if (::ioctl(fd.get(), SIOCSIFMEDIA, &ifr) < 0) {
        return fail(errnoError("SIOCSIFMEDIA " + m_name).message, errno);
    }
    return {};
}

Result<InterfaceCapabilities> Interface::getCapabilities() const
{
    auto fd = controlSocket(AF_INET);
    if (!fd) {
        return std::unexpected(errnoError("socket"));
    }
    ifreq ifr{};
    fillName(ifr, m_name);
    if (::ioctl(fd.get(), SIOCGIFCAP, &ifr) < 0) {
        return std::unexpected(errnoError("SIOCGIFCAP " + m_name));
    }
    // For SIOCGIFCAP the kernel fills ifr_reqcap with the supported set and
    // ifr_curcap with the enabled one (see ifconfig's setifcap()).
    return InterfaceCapabilities{
        .enabled = ifr.ifr_curcap,
        .supported = ifr.ifr_reqcap,
    };
}

Result<> Interface::setCapabilities(int enabled)
{
    auto fd = controlSocket(AF_INET);
    if (!fd) {
        return fail(errnoError("socket").message, errno);
    }
    ifreq ifr{};
    fillName(ifr, m_name);
    if (::ioctl(fd.get(), SIOCGIFCAP, &ifr) < 0) {
        return fail(errnoError("SIOCGIFCAP " + m_name).message, errno);
    }
    if ((enabled & ~ifr.ifr_reqcap) != 0) {
        return fail("SIOCSIFCAP " + m_name
            + ": requested capabilities are not supported by this interface");
    }
    if (((enabled ^ ifr.ifr_curcap) & IFCAP_CANTCHANGE) != 0) {
        return fail("SIOCSIFCAP " + m_name
            + ": IFCAP_CANTCHANGE capabilities cannot be changed");
    }
    if (enabled == ifr.ifr_curcap) {
        return {};
    }
    ifr.ifr_reqcap = enabled;
    if (::ioctl(fd.get(), SIOCSIFCAP, &ifr) < 0) {
        return fail(errnoError("SIOCSIFCAP " + m_name).message, errno);
    }
    return {};
}

Result<> Interface::addAddress(const Address& address)
{
    return addAddress(address, AddressOptions{});
}

Result<> Interface::addAddress(const Address& address,
    const AddressOptions& options)
{
    if (address.family == AF_INET) {
        auto fd = controlSocket(AF_INET);
        if (!fd) {
            return fail(errnoError("socket").message, errno);
        }
        ifaliasreq ifra{};
        fillName(ifra, m_name);
        auto* sin = reinterpret_cast<sockaddr_in*>(&ifra.ifra_addr);
        sin->sin_family = AF_INET;
        sin->sin_len = sizeof(sockaddr_in);
        std::memcpy(&sin->sin_addr, address.bytes.data(), 4);
        auto* mask = reinterpret_cast<sockaddr_in*>(&ifra.ifra_mask);
        mask->sin_family = AF_INET;
        mask->sin_len = sizeof(sockaddr_in);
        mask->sin_addr = prefixToMask4(address.prefixLength);
        auto* broadcast = reinterpret_cast<sockaddr_in*>(&ifra.ifra_broadaddr);
        broadcast->sin_family = AF_INET;
        broadcast->sin_len = sizeof(sockaddr_in);
        if (options.destination) {
            // Point-to-point: ifra_broadaddr carries the peer address.
            std::memcpy(&broadcast->sin_addr, options.destination->bytes.data(), 4);
        } else if (options.broadcast) {
            std::memcpy(&broadcast->sin_addr, options.broadcast->bytes.data(), 4);
        } else {
            broadcast->sin_addr.s_addr = sin->sin_addr.s_addr | ~mask->sin_addr.s_addr;
        }
        ifra.ifra_vhid = options.vhid;
        if (::ioctl(fd.get(), SIOCAIFADDR, &ifra) < 0) {
            return fail(errnoError("SIOCAIFADDR " + m_name + " " + formatAddress(address)).message, errno);
        }
        return {};
    }
    if (address.family == AF_INET6) {
        auto fd = controlSocket(AF_INET6);
        if (!fd) {
            return fail(errnoError("socket").message, errno);
        }
        in6_aliasreq ifra6{};
        fillName(ifra6, m_name);
        auto* sin6 = reinterpret_cast<sockaddr_in6*>(&ifra6.ifra_addr);
        sin6->sin6_family = AF_INET6;
        sin6->sin6_len = sizeof(sockaddr_in6);
        std::memcpy(&sin6->sin6_addr, address.bytes.data(), 16);
        auto* mask6 = reinterpret_cast<sockaddr_in6*>(&ifra6.ifra_prefixmask);
        mask6->sin6_family = AF_INET6;
        mask6->sin6_len = sizeof(sockaddr_in6);
        mask6->sin6_addr = prefixToMask6(address.prefixLength);
        if (options.destination) {
            ifra6.ifra_dstaddr.sin6_family = AF_INET6;
            ifra6.ifra_dstaddr.sin6_len = sizeof(sockaddr_in6);
            std::memcpy(&ifra6.ifra_dstaddr.sin6_addr,
                options.destination->bytes.data(), 16);
        }
        if (options.deprecated) {
            ifra6.ifra_flags |= IN6_IFF_DEPRECATED;
        }
        if (options.autoconf) {
            ifra6.ifra_flags |= IN6_IFF_AUTOCONF;
        }
        if (options.anycast) {
            ifra6.ifra_flags |= IN6_IFF_ANYCAST;
        }
        if (options.preferSource) {
            ifra6.ifra_flags |= IN6_IFF_PREFER_SOURCE;
        }
        ifra6.ifra_lifetime.ia6t_vltime =
            options.validLifetime.value_or(kInfiniteLifetime);
        ifra6.ifra_lifetime.ia6t_pltime =
            options.preferredLifetime.value_or(kInfiniteLifetime);
        ifra6.ifra_vhid = options.vhid;
        if (::ioctl(fd.get(), SIOCAIFADDR_IN6, &ifra6) < 0) {
            return fail(errnoError("SIOCAIFADDR_IN6 " + m_name + " " + formatAddress(address)).message, errno);
        }
        return {};
    }
    return fail("unsupported address family");
}

Result<> Interface::removeAddress(const Address& address)
{
    if (address.family == AF_INET) {
        auto fd = controlSocket(AF_INET);
        if (!fd) {
            return fail(errnoError("socket").message, errno);
        }
        ifreq ifr{};
        fillName(ifr, m_name);
        auto* sin = reinterpret_cast<sockaddr_in*>(&ifr.ifr_addr);
        sin->sin_family = AF_INET;
        sin->sin_len = sizeof(sockaddr_in);
        std::memcpy(&sin->sin_addr, address.bytes.data(), 4);
        if (::ioctl(fd.get(), SIOCDIFADDR, &ifr) < 0) {
            return fail(errnoError("SIOCDIFADDR " + m_name + " " + formatAddress(address)).message, errno);
        }
        return {};
    }
    if (address.family == AF_INET6) {
        auto fd = controlSocket(AF_INET6);
        if (!fd) {
            return fail(errnoError("socket").message, errno);
        }
        in6_ifreq ifr6{};
        fillName(ifr6, m_name);
        ifr6.ifr_addr.sin6_family = AF_INET6;
        ifr6.ifr_addr.sin6_len = sizeof(sockaddr_in6);
        std::memcpy(&ifr6.ifr_addr.sin6_addr, address.bytes.data(), 16);
        if (::ioctl(fd.get(), SIOCDIFADDR_IN6, &ifr6) < 0) {
            return fail(errnoError("SIOCDIFADDR_IN6 " + m_name + " " + formatAddress(address)).message, errno);
        }
        return {};
    }
    return fail("unsupported address family");
}

namespace {

// --- geneve(4) netlink (net/if_geneve.h) ---
// FreeBSD geneve parameters exist only over netlink, mirroring
// sbin/ifconfig/ifgeneve.c: RTM_NEWLINK/RTM_GETLINK with an
// ifinfomsg, IFLA_IFNAME, and a nested IFLA_LINKINFO
// (IFLA_INFO_KIND "geneve", IFLA_INFO_DATA with IFLA_GENEVE_*
// attributes). Raw AF_NETLINK, same style as kernel/Neighbor.cpp;
// no libsnl dependency.

struct NetlinkMessage {
    std::array<std::uint8_t, 1024> buffer{};
    nlmsghdr* header = nullptr;

    void init(std::uint16_t type, std::uint16_t flags, std::uint32_t seq)
    {
        header = reinterpret_cast<nlmsghdr*>(buffer.data());
        header->nlmsg_len = NLMSG_LENGTH(sizeof(ifinfomsg));
        header->nlmsg_type = type;
        header->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | flags;
        header->nlmsg_seq = seq;
        auto* info = reinterpret_cast<ifinfomsg*>(NLMSG_DATA(header));
        info->ifi_family = AF_UNSPEC;
    }

    // Append an attribute; returns its offset for nested fixup.
    std::size_t addAttr(std::uint16_t type, const void* data, std::size_t length)
    {
        const std::size_t offset = header->nlmsg_len;
        auto* attr = reinterpret_cast<nlattr*>(buffer.data() + offset);
        attr->nla_type = type;
        attr->nla_len = static_cast<std::uint16_t>(NLA_HDRLEN + length);
        if (length > 0) {
            std::memcpy(buffer.data() + offset + NLA_HDRLEN, data, length);
        }
        header->nlmsg_len += NLA_ALIGN(attr->nla_len);
        return offset;
    }

    std::size_t addNested(std::uint16_t type)
    {
        return addAttr(type | NLA_F_NESTED, nullptr, 0);
    }

    void endNested(std::size_t offset)
    {
        auto* attr = reinterpret_cast<nlattr*>(buffer.data() + offset);
        attr->nla_len = static_cast<std::uint16_t>(header->nlmsg_len - offset);
    }

    void addString(std::uint16_t type, const std::string& value)
    {
        addAttr(type, value.c_str(), value.size() + 1);
    }
    void addU8(std::uint16_t type, std::uint8_t value)
    {
        addAttr(type, &value, sizeof(value));
    }
    void addBool(std::uint16_t type, bool value)
    {
        // snl_add_msg_attr_bool encodes a u8.
        addU8(type, value ? 1 : 0);
    }
    void addU16(std::uint16_t type, std::uint16_t value)
    {
        addAttr(type, &value, sizeof(value));
    }
    void addU32(std::uint16_t type, std::uint32_t value)
    {
        addAttr(type, &value, sizeof(value));
    }
    void addIp(std::uint16_t type, const Address& address)
    {
        // snl_add_msg_attr_ip: raw address bytes, family by length.
        addAttr(type, address.bytes.data(),
            address.family == AF_INET ? 4 : 16);
    }
};

UniqueFd netlinkSocket()
{
    UniqueFd fd(::socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE));
    if (!fd) {
        return fd;
    }
    sockaddr_nl local{};
    local.nl_family = AF_NETLINK;
    if (::bind(fd.get(), reinterpret_cast<sockaddr*>(&local), sizeof(local)) < 0) {
        return UniqueFd{};
    }
    return fd;
}

Result<> netlinkSendAck(UniqueFd& fd, const NetlinkMessage& message,
    const std::string& what)
{
    sockaddr_nl kernel{};
    kernel.nl_family = AF_NETLINK;
    if (::sendto(fd.get(), message.buffer.data(), message.header->nlmsg_len, 0,
            reinterpret_cast<sockaddr*>(&kernel), sizeof(kernel)) < 0) {
        return fail(errnoError("netlink send " + what).message, errno);
    }
    std::array<std::uint8_t, 4096> reply{};
    for (;;) {
        const auto length = ::recv(fd.get(), reply.data(), reply.size(), 0);
        if (length < 0) {
            if (errno == EINTR) {
                continue;
            }
            return fail(errnoError("netlink recv " + what).message, errno);
        }
        int remaining = static_cast<int>(length);
        for (auto* msg = reinterpret_cast<nlmsghdr*>(reply.data());
             NLMSG_OK(msg, remaining); msg = NLMSG_NEXT(msg, remaining)) {
            if (msg->nlmsg_type == NLMSG_ERROR) {
                const auto* error =
                    reinterpret_cast<const nlmsgerr*>(NLMSG_DATA(msg));
                if (error->error != 0) {
                    return fail(what + ": " + std::strerror(-error->error),
                        -error->error);
                }
                return {};
            }
            if (msg->nlmsg_type == NLMSG_DONE) {
                return {};
            }
        }
    }
}

Result<> createGeneve(const std::string& name, const std::string& mode)
{
    std::uint16_t proto = 0;
    if (mode == "l2") {
        proto = GENEVE_PROTO_ETHER;
    } else if (mode == "l3") {
        proto = GENEVE_PROTO_INHERIT;
    } else {
        return fail("unknown geneve mode '" + mode + "' (l2, l3)");
    }
    auto fd = netlinkSocket();
    if (!fd) {
        return fail(errnoError("netlink socket").message, errno);
    }
    NetlinkMessage message;
    message.init(RTM_NEWLINK, NLM_F_CREATE | NLM_F_EXCL, 1);
    message.addString(IFLA_IFNAME, name);
    const auto linkinfo = message.addNested(IFLA_LINKINFO);
    message.addString(IFLA_INFO_KIND, "geneve");
    const auto data = message.addNested(IFLA_INFO_DATA);
    message.addU16(IFLA_GENEVE_PROTOCOL, proto);
    message.endNested(data);
    message.endNested(linkinfo);
    return netlinkSendAck(fd, message, "geneve create " + name);
}

struct AttrView {
    std::uint16_t type = 0;
    const std::uint8_t* data = nullptr;
    std::size_t length = 0;
};

std::vector<AttrView> parseAttrs(const std::uint8_t* start, std::size_t length)
{
    std::vector<AttrView> result;
    std::size_t offset = 0;
    while (offset + sizeof(nlattr) <= length) {
        const auto* attr = reinterpret_cast<const nlattr*>(start + offset);
        if (attr->nla_len < sizeof(nlattr)
            || offset + attr->nla_len > length) {
            break;
        }
        result.push_back(AttrView{
            static_cast<std::uint16_t>(attr->nla_type & NLA_TYPE_MASK),
            start + offset + NLA_HDRLEN,
            attr->nla_len - NLA_HDRLEN});
        offset += NLA_ALIGN(attr->nla_len);
    }
    return result;
}

template <typename T>
std::optional<T> attrValue(const AttrView& attr)
{
    if (attr.length < sizeof(T)) {
        return std::nullopt;
    }
    T value{};
    std::memcpy(&value, attr.data, sizeof(T));
    return value;
}

std::optional<Address> attrIp(const AttrView& attr)
{
    if (attr.length != 4 && attr.length != 16) {
        return std::nullopt;
    }
    Address address;
    address.family = attr.length == 4 ? AF_INET : AF_INET6;
    std::memcpy(address.bytes.data(), attr.data, attr.length);
    return address;
}

} // namespace

Result<> Interface::create(const std::string& name)
{
    return create(name, CreateParams{});
}

Result<> Interface::create(const std::string& name, const CreateParams& params)
{
    auto fd = controlSocket(AF_INET);
    if (!fd) {
        return fail(errnoError("socket").message, errno);
    }
    ifreq ifr{};
    fillName(ifr, name);
    iflaggparam laggParam{};
    if (params.laggType) {
        // laggtype is create-only: it travels in ifr_data as an
        // iflaggparam (net/if_lagg.h).
        if (*params.laggType == "ethernet") {
            laggParam.lagg_type = LAGG_TYPE_ETHERNET;
        } else if (*params.laggType == "infiniband") {
            laggParam.lagg_type = LAGG_TYPE_INFINIBAND;
        } else {
            return fail("unknown lagg type '" + *params.laggType
                + "' (ethernet, infiniband)");
        }
        ifr.ifr_data = reinterpret_cast<caddr_t>(&laggParam);
    }
    if (params.geneveMode) {
        // geneve mode is create-only and netlink-only: RTM_NEWLINK
        // with IFLA_LINKINFO kind "geneve" and IFLA_GENEVE_PROTOCOL,
        // exactly as ifconfig's geneve_create_nl does. The generic
        // clone ioctl would create an l2 interface and the mode
        // could never be changed afterwards.
        return createGeneve(name, *params.geneveMode);
    }
    if (::ioctl(fd.get(), SIOCIFCREATE2, &ifr) < 0) {
        return fail(errnoError("SIOCIFCREATE2 " + name).message, errno);
    }
    return {};
}

Result<> Interface::destroy() const
{
    auto fd = controlSocket(AF_INET);
    if (!fd) {
        return fail(errnoError("socket").message, errno);
    }
    ifreq ifr{};
    fillName(ifr, m_name);
    if (::ioctl(fd.get(), SIOCIFDESTROY, &ifr) < 0) {
        return fail(errnoError("SIOCIFDESTROY " + m_name).message, errno);
    }
    return {};
}

Result<> Interface::setVlan(const std::string& parent, std::uint16_t tag,
    std::uint16_t proto)
{
    auto fd = controlSocket(AF_INET);
    if (!fd) {
        return fail(errnoError("socket").message, errno);
    }
    ifreq ifr{};
    fillName(ifr, m_name);
    vlanreq request{};
    ::strlcpy(request.vlr_parent, parent.c_str(), IFNAMSIZ);
    request.vlr_tag = tag;
    // 0 in vlr_proto is not "default" on every path; state 802.1Q
    // explicitly unless 802.1ad was asked for.
    request.vlr_proto = proto != 0 ? proto : ETHERTYPE_VLAN;
    ifr.ifr_data = reinterpret_cast<caddr_t>(&request);
    if (::ioctl(fd.get(), SIOCSETVLAN, &ifr) < 0) {
        return fail(errnoError("SIOCSETVLAN " + m_name).message, errno);
    }
    return {};
}

bool Interface::exists(const std::string& name)
{
    return ::if_nametoindex(name.c_str()) != 0;
}

Result<InterfaceState> Interface::get(const std::string& name)
{
    auto fd = controlSocket(AF_INET);
    if (!fd) {
        return std::unexpected(errnoError("socket"));
    }

    InterfaceState state;
    state.name = name;

    ifreq ifr{};
    fillName(ifr, name);
    if (::ioctl(fd.get(), SIOCGIFFLAGS, &ifr) < 0) {
        return std::unexpected(errnoError("SIOCGIFFLAGS " + name));
    }
    state.flags = static_cast<unsigned>(static_cast<std::uint16_t>(ifr.ifr_flags))
        | (static_cast<unsigned>(static_cast<std::uint16_t>(ifr.ifr_flagshigh)) << 16);

    ifr = {};
    fillName(ifr, name);
    if (::ioctl(fd.get(), SIOCGIFMTU, &ifr) < 0) {
        return std::unexpected(errnoError("SIOCGIFMTU " + name));
    }
    state.mtu = static_cast<unsigned>(ifr.ifr_mtu);

    char description[256] = {};
    ifr = {};
    fillName(ifr, name);
    ifr.ifr_buffer.buffer = description;
    ifr.ifr_buffer.length = sizeof(description) - 1;
    if (::ioctl(fd.get(), SIOCGIFDESCR, &ifr) == 0) {
        description[std::min<std::size_t>(ifr.ifr_buffer.length, sizeof(description) - 1)] = '\0';
        state.description = description;
    }

    ifaddrs* ifap = nullptr;
    if (::getifaddrs(&ifap) != 0) {
        return std::unexpected(errnoError("getifaddrs"));
    }
    state.ifIndex = ::if_nametoindex(name.c_str());
    for (auto* ifa = ifap; ifa; ifa = ifa->ifa_next) {
        if (!ifa->ifa_addr || name != ifa->ifa_name) {
            continue;
        }
        if (ifa->ifa_addr->sa_family == AF_LINK && ifa->ifa_data) {
            const auto* data = static_cast<const if_data*>(ifa->ifa_data);
            state.ifType = data->ifi_type;
            state.speed = data->ifi_baudrate;
            state.counters.inOctets = data->ifi_ibytes;
            state.counters.outOctets = data->ifi_obytes;
            state.counters.inMulticast = data->ifi_imcasts;
            state.counters.outMulticast = data->ifi_omcasts;
            // ifi_ipackets/ifi_opackets are totals including multicast
            // and broadcast; unicast is the remainder.
            state.counters.inUnicast =
                unicastPackets(data->ifi_ipackets, data->ifi_imcasts);
            state.counters.outUnicast =
                unicastPackets(data->ifi_opackets, data->ifi_omcasts);
            state.counters.inErrors = data->ifi_ierrors;
            state.counters.outErrors = data->ifi_oerrors;
            state.counters.inDrops = data->ifi_iqdrops;
            state.counters.outDrops = data->ifi_oqdrops;
            state.counters.unknownProtocols = data->ifi_noproto;
            state.counters.collisions = data->ifi_collisions;
            state.counters.discontinuityTime = data->ifi_epoch;
            state.lastChange = static_cast<std::uint64_t>(data->ifi_lastchange.tv_sec);
            state.linkState = data->ifi_link_state;

            const auto* sdl = reinterpret_cast<const sockaddr_dl*>(ifa->ifa_addr);
            if (sdl->sdl_alen > 0) {
                const auto* mac = reinterpret_cast<const unsigned char*>(LLADDR(sdl));
                char buffer[64] = {};
                std::size_t offset = 0;
                for (int i = 0; i < sdl->sdl_alen && offset + 4 < sizeof(buffer); ++i) {
                    offset += std::snprintf(buffer + offset, sizeof(buffer) - offset,
                        i ? ":%02x" : "%02x", mac[i]);
                }
                state.physAddress = buffer;
            }
        }
        if (ifa->ifa_addr->sa_family == AF_INET || ifa->ifa_addr->sa_family == AF_INET6) {
            auto addr = addressFromSockaddr(ifa->ifa_addr, ifa->ifa_netmask);
            if (addr.family != 0
                && !(addr.family == AF_INET6 && IN6_IS_ADDR_MULTICAST(reinterpret_cast<in6_addr*>(addr.bytes.data())))) {
                state.addresses.push_back(addr);
                AddressInfo info;
                info.address = addr;
                if (addr.family == AF_INET6) {
                    const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(ifa->ifa_addr);
                    if (IN6_IS_ADDR_LINKLOCAL(&sin6->sin6_addr)) {
                        info.origin = "link-layer";
                    }
                    // Address flags (tentative/duplicate/deprecated) via
                    // SIOCGIFAFLAG_IN6; failure leaves status preferred
                    // only when the ioctl is unsupported for this address.
                    auto fd6 = controlSocket(AF_INET6);
                    if (fd6) {
                        in6_ifreq ifr6{};
                        fillName(ifr6, name);
                        ifr6.ifr_addr = *sin6;
                        if (::ioctl(fd6.get(), SIOCGIFAFLAG_IN6, &ifr6) == 0) {
                            const int flags6 = ifr6.ifr_ifru.ifru_flags6;
                            info.tentative = (flags6 & IN6_IFF_TENTATIVE) != 0;
                            info.duplicated = (flags6 & IN6_IFF_DUPLICATED) != 0;
                            if (info.duplicated) {
                                info.status = "duplicate";
                            } else if (info.tentative) {
                                info.status = "tentative";
                            } else if ((flags6 & IN6_IFF_DEPRECATED) != 0) {
                                info.status = "deprecated";
                            } else if ((flags6 & IN6_IFF_AUTOCONF) != 0) {
                                info.origin = "link-layer";
                            }
                        }
                    }
                }
                state.addressInfo.push_back(std::move(info));
            }
        }
    }
    ::freeifaddrs(ifap);

    if (auto fib = Interface(name).getFib()) {
        state.fib = *fib;
        state.fibKnown = true;
    }
    return state;
}

Result<std::vector<InterfaceState>> Interface::list()
{
    ifaddrs* ifap = nullptr;
    if (::getifaddrs(&ifap) != 0) {
        return std::unexpected(errnoError("getifaddrs"));
    }
    std::vector<std::string> names;
    for (auto* ifa = ifap; ifa; ifa = ifa->ifa_next) {
        if (std::find(names.begin(), names.end(), ifa->ifa_name) == names.end()) {
            names.emplace_back(ifa->ifa_name);
        }
    }
    ::freeifaddrs(ifap);

    std::vector<InterfaceState> result;
    result.reserve(names.size());
    for (const auto& name : names) {
        auto state = get(name);
        if (state) {
            result.push_back(std::move(*state));
        }
    }
    return result;
}


Result<> Interface::clearVlan()
{
    return setVlan("", 0);
}

namespace {

Result<> bridgeRequest(const std::string& bridge, unsigned long command,
    void* data, std::size_t length, bool set)
{
    auto fd = controlSocket(AF_LOCAL);
    if (!fd) {
        return fail(errnoError("socket").message, errno);
    }
    ifdrv request{};
    ::strlcpy(request.ifd_name, bridge.c_str(), IFNAMSIZ);
    request.ifd_cmd = command;
    request.ifd_len = length;
    request.ifd_data = data;
    if (::ioctl(fd.get(), set ? SIOCSDRVSPEC : SIOCGDRVSPEC, &request) < 0) {
        return fail(errnoError("bridge ioctl " + bridge).message, errno);
    }
    return {};
}

sockaddr_storage toSockaddr(const Address& address)
{
    sockaddr_storage storage{};
    if (address.family == AF_INET) {
        auto* sin = reinterpret_cast<sockaddr_in*>(&storage);
        sin->sin_family = AF_INET;
        sin->sin_len = sizeof(sockaddr_in);
        std::memcpy(&sin->sin_addr, address.bytes.data(), 4);
    } else {
        auto* sin6 = reinterpret_cast<sockaddr_in6*>(&storage);
        sin6->sin6_family = AF_INET6;
        sin6->sin6_len = sizeof(sockaddr_in6);
        std::memcpy(&sin6->sin6_addr, address.bytes.data(), 16);
    }
    return storage;
}

std::optional<Address> fromSockaddr(const sockaddr_storage& storage)
{
    Address address;
    if (storage.ss_family == AF_INET) {
        address.family = AF_INET;
        address.prefixLength = 32;
        std::memcpy(address.bytes.data(),
            &reinterpret_cast<const sockaddr_in*>(&storage)->sin_addr, 4);
        return address;
    }
    if (storage.ss_family == AF_INET6) {
        address.family = AF_INET6;
        address.prefixLength = 128;
        std::memcpy(address.bytes.data(),
            &reinterpret_cast<const sockaddr_in6*>(&storage)->sin6_addr, 16);
        return address;
    }
    return std::nullopt;
}

} // namespace

Result<std::vector<std::string>> Interface::bridgeMembers() const
{
    std::vector<ifbreq> buffer(64);
    for (;;) {
        ifbifconf config{};
        config.ifbic_len = static_cast<std::uint32_t>(buffer.size() * sizeof(ifbreq));
        config.ifbic_req = buffer.data();
        if (auto res = bridgeRequest(m_name, BRDGGIFS, &config, sizeof(config), false); !res) {
            return std::unexpected(res.error());
        }
        const std::size_t count = config.ifbic_len / sizeof(ifbreq);
        if (count < buffer.size()) {
            std::vector<std::string> result;
            for (std::size_t i = 0; i < count; ++i) {
                result.emplace_back(buffer[i].ifbr_ifsname);
            }
            return result;
        }
        buffer.resize(buffer.size() * 2);
    }
}

Result<> Interface::addBridgeMember(const std::string& member)
{
    ifbreq request{};
    ::strlcpy(request.ifbr_ifsname, member.c_str(), IFNAMSIZ);
    return bridgeRequest(m_name, BRDGADD, &request, sizeof(request), true);
}

Result<> Interface::removeBridgeMember(const std::string& member)
{
    ifbreq request{};
    ::strlcpy(request.ifbr_ifsname, member.c_str(), IFNAMSIZ);
    return bridgeRequest(m_name, BRDGDEL, &request, sizeof(request), true);
}

Result<std::vector<std::string>> Interface::laggPorts() const
{
    auto fd = controlSocket(AF_LOCAL);
    if (!fd) {
        return std::unexpected(errnoError("socket"));
    }
    std::vector<lagg_reqport> ports(LAGG_MAX_PORTS);
    lagg_reqall request{};
    ::strlcpy(request.ra_ifname, m_name.c_str(), IFNAMSIZ);
    request.ra_size = static_cast<int>(ports.size() * sizeof(lagg_reqport));
    request.ra_port = ports.data();
    if (::ioctl(fd.get(), SIOCGLAGG, &request) < 0) {
        return std::unexpected(errnoError("SIOCGLAGG " + m_name));
    }
    std::vector<std::string> result;
    const int count = std::min(request.ra_ports, static_cast<int>(ports.size()));
    for (int i = 0; i < count; ++i) {
        result.emplace_back(ports[static_cast<std::size_t>(i)].rp_portname);
    }
    return result;
}

Result<std::string> Interface::laggProtocol() const
{
    auto fd = controlSocket(AF_LOCAL);
    if (!fd) {
        return std::unexpected(errnoError("socket"));
    }
    lagg_reqall request{};
    ::strlcpy(request.ra_ifname, m_name.c_str(), IFNAMSIZ);
    if (::ioctl(fd.get(), SIOCGLAGG, &request) < 0) {
        return std::unexpected(errnoError("SIOCGLAGG " + m_name));
    }
    constexpr lagg_protos protos[] = LAGG_PROTOS;
    for (const auto& proto : protos) {
        if (proto.lp_proto == request.ra_proto) {
            return std::string(proto.lp_name);
        }
    }
    return fail("unknown lagg protocol " + std::to_string(request.ra_proto)
        + " on " + m_name);
}

Result<> Interface::addLaggPort(const std::string& port)
{
    auto fd = controlSocket(AF_LOCAL);
    if (!fd) {
        return fail(errnoError("socket").message, errno);
    }
    lagg_reqport request{};
    ::strlcpy(request.rp_ifname, m_name.c_str(), IFNAMSIZ);
    ::strlcpy(request.rp_portname, port.c_str(), IFNAMSIZ);
    if (::ioctl(fd.get(), SIOCSLAGGPORT, &request) < 0) {
        return fail(errnoError("SIOCSLAGGPORT " + m_name + " " + port).message, errno);
    }
    return {};
}

Result<> Interface::removeLaggPort(const std::string& port)
{
    auto fd = controlSocket(AF_LOCAL);
    if (!fd) {
        return fail(errnoError("socket").message, errno);
    }
    lagg_reqport request{};
    ::strlcpy(request.rp_ifname, m_name.c_str(), IFNAMSIZ);
    ::strlcpy(request.rp_portname, port.c_str(), IFNAMSIZ);
    if (::ioctl(fd.get(), SIOCSLAGGDELPORT, &request) < 0) {
        return fail(errnoError("SIOCSLAGGDELPORT " + m_name + " " + port).message, errno);
    }
    return {};
}

Result<> Interface::setLaggProtocol(const std::string& protocol)
{
    constexpr lagg_protos protos[] = LAGG_PROTOS;
    std::optional<int> value;
    for (const auto& proto : protos) {
        if (protocol == proto.lp_name) {
            value = proto.lp_proto;
        }
    }
    if (!value) {
        return fail("unknown lagg protocol '" + protocol
            + "' (failover, lacp, loadbalance, roundrobin, broadcast, none)");
    }
    auto fd = controlSocket(AF_LOCAL);
    if (!fd) {
        return fail(errnoError("socket").message, errno);
    }
    lagg_reqall request{};
    ::strlcpy(request.ra_ifname, m_name.c_str(), IFNAMSIZ);
    request.ra_proto = *value;
    if (::ioctl(fd.get(), SIOCSLAGG, &request) < 0) {
        return fail(errnoError("SIOCSLAGG " + m_name).message, errno);
    }
    return {};
}

Result<> Interface::setTunnel(const Address& source, const Address& destination)
{
    if (source.family != destination.family
        || (source.family != AF_INET && source.family != AF_INET6)) {
        return fail("tunnel source and destination must share an IP family");
    }
    auto fd = controlSocket(source.family);
    if (!fd) {
        return fail(errnoError("socket").message, errno);
    }
    if (source.family == AF_INET) {
        ifaliasreq request{};
        fillName(request, m_name);
        const auto src = toSockaddr(source);
        const auto dst = toSockaddr(destination);
        std::memcpy(&request.ifra_addr, &src, sizeof(sockaddr_in));
        std::memcpy(&request.ifra_broadaddr, &dst, sizeof(sockaddr_in));
        if (::ioctl(fd.get(), SIOCSIFPHYADDR, &request) < 0) {
            return fail(errnoError("SIOCSIFPHYADDR " + m_name).message, errno);
        }
        return {};
    }
    in6_aliasreq request{};
    fillName(request, m_name);
    request.ifra_addr.sin6_family = AF_INET6;
    request.ifra_addr.sin6_len = sizeof(sockaddr_in6);
    std::memcpy(&request.ifra_addr.sin6_addr, source.bytes.data(), 16);
    request.ifra_dstaddr.sin6_family = AF_INET6;
    request.ifra_dstaddr.sin6_len = sizeof(sockaddr_in6);
    std::memcpy(&request.ifra_dstaddr.sin6_addr, destination.bytes.data(), 16);
    if (::ioctl(fd.get(), SIOCSIFPHYADDR_IN6, &request) < 0) {
        return fail(errnoError("SIOCSIFPHYADDR_IN6 " + m_name).message, errno);
    }
    return {};
}

Result<> Interface::clearTunnel()
{
    auto fd = controlSocket(AF_INET);
    if (!fd) {
        return fail(errnoError("socket").message, errno);
    }
    ifreq request{};
    fillName(request, m_name);
    if (::ioctl(fd.get(), SIOCDIFPHYADDR, &request) < 0) {
        return fail(errnoError("SIOCDIFPHYADDR " + m_name).message, errno);
    }
    return {};
}

Result<std::optional<std::pair<Address, Address>>> Interface::tunnel() const
{
    auto fd = controlSocket(AF_INET);
    if (!fd) {
        return std::unexpected(errnoError("socket"));
    }
    ifaliasreq request{};
    fillName(request, m_name);
    if (::ioctl(fd.get(), SIOCGIFPHYADDR, &request) == 0) {
        sockaddr_storage src{};
        sockaddr_storage dst{};
        std::memcpy(&src, &request.ifra_addr, sizeof(sockaddr_in));
        std::memcpy(&dst, &request.ifra_broadaddr, sizeof(sockaddr_in));
        auto source = fromSockaddr(src);
        auto destination = fromSockaddr(dst);
        if (source && destination && source->bytes != Address{}.bytes) {
            return std::pair{*source, *destination};
        }
    }
    auto fd6 = controlSocket(AF_INET6);
    if (!fd6) {
        return std::unexpected(errnoError("socket"));
    }
    in6_aliasreq request6{};
    fillName(request6, m_name);
    if (::ioctl(fd6.get(), SIOCGIFPHYADDR_IN6, &request6) < 0) {
        if (errno == EADDRNOTAVAIL || errno == EINVAL || errno == ENXIO) {
            return std::optional<std::pair<Address, Address>>{};
        }
        return std::unexpected(errnoError("SIOCGIFPHYADDR_IN6 " + m_name));
    }
    Address source;
    source.family = AF_INET6;
    source.prefixLength = 128;
    std::memcpy(source.bytes.data(), &request6.ifra_addr.sin6_addr, 16);
    Address destination;
    destination.family = AF_INET6;
    destination.prefixLength = 128;
    std::memcpy(destination.bytes.data(), &request6.ifra_dstaddr.sin6_addr, 16);
    if (source.bytes == Address{}.bytes) {
        return std::optional<std::pair<Address, Address>>{};
    }
    return std::pair{source, destination};
}

Result<Interface::Nd6Flags> Interface::nd6Flags() const
{
    auto fd = controlSocket(AF_INET6);
    if (!fd) {
        return std::unexpected(errnoError("socket"));
    }
    in6_ndireq request{};
    ::strlcpy(request.ifname, m_name.c_str(), IFNAMSIZ);
    if (::ioctl(fd.get(), SIOCGIFINFO_IN6, &request) < 0) {
        return std::unexpected(errnoError("SIOCGIFINFO_IN6 " + m_name));
    }
    Nd6Flags flags;
    flags.raw = request.ndi.flags;
    flags.acceptRtadv = (flags.raw & ND6_IFF_ACCEPT_RTADV) != 0;
    flags.ifDisabled = (flags.raw & ND6_IFF_IFDISABLED) != 0;
    flags.noDad = (flags.raw & ND6_IFF_NO_DAD) != 0;
    flags.autoLinkLocal = (flags.raw & ND6_IFF_AUTO_LINKLOCAL) != 0;
#ifdef ND6_IFF_NO_RADR
    flags.noRadr = (flags.raw & ND6_IFF_NO_RADR) != 0;
#endif
#ifdef ND6_IFF_DEFAULTIF
    flags.defaultInterface = (flags.raw & ND6_IFF_DEFAULTIF) != 0;
#endif
#ifdef ND6_IFF_NUD
    flags.nud = (flags.raw & ND6_IFF_NUD) != 0;
#endif
#ifdef ND6_IFF_NO_PREFER_IFACE
    flags.noPreferIface = (flags.raw & ND6_IFF_NO_PREFER_IFACE) != 0;
#endif
#ifdef ND6_IFF_STABLEADDR
    flags.stableAddress = (flags.raw & ND6_IFF_STABLEADDR) != 0;
#endif
    return flags;
}

Result<> Interface::setNd6Flags(const Nd6Flags& wanted)
{
    auto fd = controlSocket(AF_INET6);
    if (!fd) {
        return fail(errnoError("socket").message, errno);
    }
    in6_ndireq request{};
    ::strlcpy(request.ifname, m_name.c_str(), IFNAMSIZ);
    if (::ioctl(fd.get(), SIOCGIFINFO_IN6, &request) < 0) {
        return fail(errnoError("SIOCGIFINFO_IN6 " + m_name).message, errno);
    }
    auto apply = [&request](std::uint32_t bit, bool on) {
        if (on) {
            request.ndi.flags |= bit;
        } else {
            request.ndi.flags &= ~bit;
        }
    };
    apply(ND6_IFF_ACCEPT_RTADV, wanted.acceptRtadv);
    apply(ND6_IFF_IFDISABLED, wanted.ifDisabled);
    apply(ND6_IFF_NO_DAD, wanted.noDad);
    apply(ND6_IFF_AUTO_LINKLOCAL, wanted.autoLinkLocal);
#ifdef ND6_IFF_NO_RADR
    apply(ND6_IFF_NO_RADR, wanted.noRadr);
#endif
#ifdef ND6_IFF_DEFAULTIF
    apply(ND6_IFF_DEFAULTIF, wanted.defaultInterface);
#endif
#ifdef ND6_IFF_NUD
    apply(ND6_IFF_NUD, wanted.nud);
#endif
#ifdef ND6_IFF_NO_PREFER_IFACE
    apply(ND6_IFF_NO_PREFER_IFACE, wanted.noPreferIface);
#endif
#ifdef ND6_IFF_STABLEADDR
    apply(ND6_IFF_STABLEADDR, wanted.stableAddress);
#endif
    if (::ioctl(fd.get(), SIOCSIFINFO_IN6, &request) < 0) {
        return fail(errnoError("SIOCSIFINFO_IN6 " + m_name).message, errno);
    }
    return {};
}

Result<std::vector<std::string>> Interface::cloneTypes()
{
    auto fd = controlSocket(AF_INET);
    if (!fd) {
        return std::unexpected(errnoError("socket"));
    }
    std::vector<char> buffer(4096);
    for (;;) {
        if_clonereq request{};
        request.ifcr_count = static_cast<int>(buffer.size() / IFNAMSIZ);
        request.ifcr_buffer = buffer.data();
        if (::ioctl(fd.get(), SIOCGIFCLONERS, &request) < 0) {
            return std::unexpected(errnoError("SIOCGIFCLONERS"));
        }
        if (request.ifcr_total <= request.ifcr_count) {
            std::vector<std::string> result;
            for (int i = 0; i < request.ifcr_total; ++i) {
                result.emplace_back(buffer.data() + i * IFNAMSIZ);
            }
            return result;
        }
        buffer.resize(static_cast<std::size_t>(request.ifcr_total) * IFNAMSIZ);
    }
}

bool Interface::isCloneType(const std::string& name)
{
    auto types = cloneTypes();
    if (!types) {
        return false;
    }
    return std::find(types->begin(), types->end(), name) != types->end();
}

std::string ianaIfType(std::uint8_t ifType)
{
    switch (ifType) {
    case IFT_ETHER: return "ethernetCsmacd";
    case IFT_LOOP: return "softwareLoopback";
    case IFT_BRIDGE: return "bridge";
    case IFT_L2VLAN: return "l2vlan";
    case IFT_IEEE8023ADLAG: return "ieee8023adLag";
    case IFT_IEEE80211: return "ieee80211";
    case IFT_PPP: return "ppp";
    case IFT_SLIP: return "slip";
    case IFT_GIF: return "gif"; // stelleri-if-type; iana has only tunnel
    case IFT_TUNNEL: return "tunnel";
#ifdef IFT_WIREGUARD
    case IFT_WIREGUARD: return "wg"; // stelleri-if-type
#endif
#ifdef IFT_ENC
    case IFT_ENC: return "enc"; // stelleri-if-type
#endif
#ifdef IFT_PFLOG
    case IFT_PFLOG: return "pflog"; // stelleri-if-type
#endif
#ifdef IFT_PFSYNC
    case IFT_PFSYNC: return "pfsync"; // stelleri-if-type
#endif
    case IFT_PROPVIRTUAL: return "propVirtual";
    case IFT_INFINIBAND: return "infiniband";
    case IFT_STF: return "sixToFour";
    default: return "other";
    }
}

namespace {

// FreeBSD clone drivers with no iana-if-type identity; these are the
// stelleri-if-type identities. carp is absent on purpose: since
// FreeBSD 10 it is not a pseudo-interface and has no cloner. pppoe is
// absent: FreeBSD has no such cloner (that is OpenBSD). sppp appears
// only via netgraph, not if_clone. wlan is a VAP cloned from a parent
// radio by the wireless plugin, not by name alone.
constexpr const char* kStelleriIfTypes[] = {
    "epair", "tap", "tun", "gif", "gre", "vxlan", "geneve", "wg",
    "ovpn", "me", "disc", "enc", "faith", "pflog", "pfsync",
};

} // namespace

bool isStelleriIfType(const std::string& identity)
{
    for (const char* name : kStelleriIfTypes) {
        if (identity == name) {
            return true;
        }
    }
    return false;
}

std::optional<std::string> cloneDriverForIanaType(const std::string& identity)
{
    if (identity == "l2vlan") return "vlan";
    if (identity == "bridge") return "bridge";
    if (identity == "ieee8023adLag") return "lagg";
    if (identity == "softwareLoopback") return "lo";
    if (identity == "sixToFour") return "stf";
    if (isStelleriIfType(identity)) return identity;
    // ethernetCsmacd/ieee80211 are physical (wlan VAPs are cloned from
    // a parent radio by the wireless plugin); tunnel/other/propVirtual
    // do not name one driver. The caller must require clone-type.
    return std::nullopt;
}

std::optional<std::string> ianaTypeForCloneDriver(const std::string& driver)
{
    if (driver == "vlan") return "l2vlan";
    if (driver == "bridge") return "bridge";
    if (driver == "lagg") return "ieee8023adLag";
    if (driver == "lo") return "softwareLoopback";
    if (driver == "stf") return "sixToFour";
    if (driver == "wlan") return "ieee80211";
    if (isStelleriIfType(driver)) {
        return driver; // stelleri-if-type identity
    }
    return std::nullopt;
}

std::optional<std::string> epairPeer(const std::string& name)
{
    if (!name.starts_with("epair") || name.size() < 7) {
        return std::nullopt;
    }
    const char end = name.back();
    if (end != 'a' && end != 'b') {
        return std::nullopt;
    }
    for (std::size_t i = 5; i + 1 < name.size(); ++i) {
        if (name[i] < '0' || name[i] > '9') {
            return std::nullopt;
        }
    }
    std::string peer = name;
    peer.back() = end == 'a' ? 'b' : 'a';
    return peer;
}

std::string stelleriIfType(const std::string& cloneDriverOrName)
{
    // Strip a trailing unit (and epair a/b suffix) to get the driver.
    std::string driver;
    for (const char c : cloneDriverOrName) {
        if (c >= '0' && c <= '9') {
            break;
        }
        driver += c;
    }
    if (driver.empty()) {
        driver = cloneDriverOrName;
    }
    return driver;
}

// ---------------------------------------------------------------------
// Generic parameters, bridge/lagg/gif/gre/vxlan/carp/pfsync parameters.
// All of these are the ioctls ifconfig(8) uses; no shelling out.
// ---------------------------------------------------------------------

namespace {

struct FlagName {
    const char* name;
    unsigned bit;
    bool inverted; // "arp" is on when IFF_NOARP is clear
};

constexpr FlagName kFlagNames[] = {
    {"up", IFF_UP, false},
    {"broadcast", IFF_BROADCAST, false},
    {"debug", IFF_DEBUG, false},
    {"loopback", IFF_LOOPBACK, false},
    {"pointopoint", IFF_POINTOPOINT, false},
    {"arp", IFF_NOARP, true},
    {"promisc", IFF_PROMISC, false},
    {"allmulti", IFF_ALLMULTI, false},
    {"simplex", IFF_SIMPLEX, false},
    {"link0", IFF_LINK0, false},
    {"link1", IFF_LINK1, false},
    {"link2", IFF_LINK2, false},
    {"multicast", IFF_MULTICAST, false},
#ifdef IFF_STATICARP
    {"staticarp", IFF_STATICARP, false},
#endif
#ifdef IFF_STICKYARP
    {"stickyarp", IFF_STICKYARP, false},
#endif
#ifdef IFF_MONITOR
    {"monitor", IFF_MONITOR, false},
#endif
#ifdef IFF_PPROMISC
    {"ppromisc", IFF_PPROMISC, false},
#endif
};

const FlagName* findFlag(const std::string& name)
{
    for (const auto& flag : kFlagNames) {
        if (name == flag.name) {
            return &flag;
        }
    }
    return nullptr;
}

} // namespace

std::vector<std::string> interfaceFlagNames()
{
    std::vector<std::string> names;
    for (const auto& flag : kFlagNames) {
        names.emplace_back(flag.name);
    }
    return names;
}

std::vector<std::string> interfaceFlagsOn(unsigned flags)
{
    std::vector<std::string> names;
    for (const auto& flag : kFlagNames) {
        const bool bitSet = (flags & flag.bit) != 0;
        if (flag.inverted ? !bitSet : bitSet) {
            names.emplace_back(flag.name);
        }
    }
    return names;
}

Result<unsigned> Interface::flags() const
{
    auto fd = controlSocket(AF_INET);
    if (!fd) {
        return fail(errnoError("socket").message, errno);
    }
    ifreq ifr{};
    fillName(ifr, m_name);
    if (::ioctl(fd.get(), SIOCGIFFLAGS, &ifr) < 0) {
        return fail(errnoError("SIOCGIFFLAGS " + m_name).message, errno);
    }
    return static_cast<unsigned>(ifr.ifr_flags) & 0xffffu;
}

Result<> Interface::setFlag(const std::string& name, bool on)
{
    const FlagName* flag = findFlag(name);
    if (flag == nullptr) {
        return fail("unknown interface flag '" + name + "'");
    }
    auto fd = controlSocket(AF_INET);
    if (!fd) {
        return fail(errnoError("socket").message, errno);
    }
    ifreq ifr{};
    fillName(ifr, m_name);
    if (::ioctl(fd.get(), SIOCGIFFLAGS, &ifr) < 0) {
        return fail(errnoError("SIOCGIFFLAGS " + m_name).message, errno);
    }
    const bool bitOn = flag->inverted ? !on : on;
    if (bitOn) {
        ifr.ifr_flags |= static_cast<short>(flag->bit);
    } else {
        ifr.ifr_flags &= static_cast<short>(~flag->bit);
    }
    if (::ioctl(fd.get(), SIOCSIFFLAGS, &ifr) < 0) {
        return fail(errnoError("SIOCSIFFLAGS " + m_name + " " + name).message,
            errno);
    }
    return {};
}

Result<int> Interface::metric() const
{
    auto fd = controlSocket(AF_INET);
    if (!fd) {
        return fail(errnoError("socket").message, errno);
    }
    ifreq ifr{};
    fillName(ifr, m_name);
    if (::ioctl(fd.get(), SIOCGIFMETRIC, &ifr) < 0) {
        return fail(errnoError("SIOCGIFMETRIC " + m_name).message, errno);
    }
    return ifr.ifr_metric;
}

Result<> Interface::setMetric(int metric)
{
    auto fd = controlSocket(AF_INET);
    if (!fd) {
        return fail(errnoError("socket").message, errno);
    }
    ifreq ifr{};
    fillName(ifr, m_name);
    ifr.ifr_metric = metric;
    if (::ioctl(fd.get(), SIOCSIFMETRIC, &ifr) < 0) {
        return fail(errnoError("SIOCSIFMETRIC " + m_name).message, errno);
    }
    return {};
}

Result<> Interface::setEtherAddress(const std::array<std::uint8_t, 6>& mac)
{
    auto fd = controlSocket(AF_LOCAL);
    if (!fd) {
        return fail(errnoError("socket").message, errno);
    }
    ifreq ifr{};
    fillName(ifr, m_name);
    ifr.ifr_addr.sa_family = AF_LINK;
    ifr.ifr_addr.sa_len = ETHER_ADDR_LEN;
    std::memcpy(ifr.ifr_addr.sa_data, mac.data(), mac.size());
    if (::ioctl(fd.get(), SIOCSIFLLADDR, &ifr) < 0) {
        return fail(errnoError("SIOCSIFLLADDR " + m_name).message, errno);
    }
    return {};
}

Result<std::array<std::uint8_t, 6>> Interface::setRandomEtherAddress()
{
    std::array<std::uint8_t, 6> mac{};
    ::arc4random_buf(mac.data(), mac.size());
    // Locally administered, unicast (ifconfig 'ether random').
    mac[0] = static_cast<std::uint8_t>((mac[0] & 0xfc) | 0x02);
    if (auto res = setEtherAddress(mac); !res) {
        return std::unexpected(res.error());
    }
    return mac;
}

Result<std::vector<std::string>> Interface::groups() const
{
    auto fd = controlSocket(AF_INET);
    if (!fd) {
        return fail(errnoError("socket").message, errno);
    }
    ifgroupreq request{};
    ::strlcpy(request.ifgr_name, m_name.c_str(), IFNAMSIZ);
    if (::ioctl(fd.get(), SIOCGIFGROUP, &request) < 0) {
        return fail(errnoError("SIOCGIFGROUP " + m_name).message, errno);
    }
    const std::size_t count = request.ifgr_len / sizeof(ifg_req);
    std::vector<ifg_req> entries(count);
    if (count > 0) {
        request.ifgr_groups = entries.data();
        if (::ioctl(fd.get(), SIOCGIFGROUP, &request) < 0) {
            return fail(errnoError("SIOCGIFGROUP " + m_name).message, errno);
        }
    }
    std::vector<std::string> groups;
    for (const auto& entry : entries) {
        groups.emplace_back(entry.ifgrq_group);
    }
    return groups;
}

Result<> Interface::addGroup(const std::string& group)
{
    auto fd = controlSocket(AF_INET);
    if (!fd) {
        return fail(errnoError("socket").message, errno);
    }
    ifgroupreq request{};
    ::strlcpy(request.ifgr_name, m_name.c_str(), IFNAMSIZ);
    ::strlcpy(request.ifgr_group, group.c_str(), IFNAMSIZ);
    if (::ioctl(fd.get(), SIOCAIFGROUP, &request) < 0) {
        return fail(errnoError("SIOCAIFGROUP " + m_name + " " + group).message,
            errno);
    }
    return {};
}

Result<> Interface::removeGroup(const std::string& group)
{
    auto fd = controlSocket(AF_INET);
    if (!fd) {
        return fail(errnoError("socket").message, errno);
    }
    ifgroupreq request{};
    ::strlcpy(request.ifgr_name, m_name.c_str(), IFNAMSIZ);
    ::strlcpy(request.ifgr_group, group.c_str(), IFNAMSIZ);
    if (::ioctl(fd.get(), SIOCDIFGROUP, &request) < 0) {
        return fail(errnoError("SIOCDIFGROUP " + m_name + " " + group).message,
            errno);
    }
    return {};
}

Result<std::uint32_t> Interface::tunnelFib() const
{
#ifdef SIOCGTUNFIB
    auto fd = controlSocket(AF_INET);
    if (!fd) {
        return fail(errnoError("socket").message, errno);
    }
    ifreq ifr{};
    fillName(ifr, m_name);
    if (::ioctl(fd.get(), SIOCGTUNFIB, &ifr) < 0) {
        return fail(errnoError("SIOCGTUNFIB " + m_name).message, errno);
    }
    return static_cast<std::uint32_t>(ifr.ifr_fib);
#else
    return fail("SIOCGTUNFIB not in system headers");
#endif
}

Result<> Interface::setTunnelFib(std::uint32_t fib)
{
    // ifr_fib is an int; a larger FIB would wrap negative and the
    // kernel would reject it as EINVAL without saying why.
    if (fib > static_cast<std::uint32_t>(std::numeric_limits<int>::max())) {
        return fail("tunnel FIB " + std::to_string(fib) + " for " + m_name
            + " does not fit ifr_fib");
    }
#ifdef SIOCSTUNFIB
    auto fd = controlSocket(AF_INET);
    if (!fd) {
        return fail(errnoError("socket").message, errno);
    }
    ifreq ifr{};
    fillName(ifr, m_name);
    ifr.ifr_fib = static_cast<int>(fib);
    if (::ioctl(fd.get(), SIOCSTUNFIB, &ifr) < 0) {
        return fail(errnoError("SIOCSTUNFIB " + m_name).message, errno);
    }
    return {};
#else
    return fail("SIOCSTUNFIB not in system headers");
#endif
}

Result<std::optional<std::uint8_t>> Interface::pcp() const
{
#ifdef SIOCGLANPCP
    auto fd = controlSocket(AF_INET);
    if (!fd) {
        return fail(errnoError("socket").message, errno);
    }
    ifreq ifr{};
    fillName(ifr, m_name);
    if (::ioctl(fd.get(), SIOCGLANPCP, &ifr) < 0) {
        return fail(errnoError("SIOCGLANPCP " + m_name).message, errno);
    }
    if (ifr.ifr_lan_pcp == IFNET_PCP_NONE) {
        return std::optional<std::uint8_t>{};
    }
    return std::optional<std::uint8_t>{ifr.ifr_lan_pcp};
#else
    return fail("SIOCGLANPCP not in system headers");
#endif
}

Result<> Interface::setPcp(std::optional<std::uint8_t> pcp)
{
#ifdef SIOCSLANPCP
    auto fd = controlSocket(AF_INET);
    if (!fd) {
        return fail(errnoError("socket").message, errno);
    }
    ifreq ifr{};
    fillName(ifr, m_name);
    ifr.ifr_lan_pcp = pcp.value_or(IFNET_PCP_NONE);
    if (::ioctl(fd.get(), SIOCSLANPCP, &ifr) < 0) {
        return fail(errnoError("SIOCSLANPCP " + m_name).message, errno);
    }
    return {};
#else
    return fail("SIOCSLANPCP not in system headers");
#endif
}

Result<std::tuple<std::string, std::uint16_t, std::uint16_t>>
Interface::vlan() const
{
    auto fd = controlSocket(AF_INET);
    if (!fd) {
        return fail(errnoError("socket").message, errno);
    }
    vlanreq request{};
    ifreq ifr{};
    fillName(ifr, m_name);
    ifr.ifr_data = reinterpret_cast<caddr_t>(&request);
    if (::ioctl(fd.get(), SIOCGETVLAN, &ifr) < 0) {
        return fail(errnoError("SIOCGETVLAN " + m_name).message, errno);
    }
    return std::tuple{std::string(request.vlr_parent), request.vlr_tag,
        request.vlr_proto};
}

namespace {

struct BridgeFlagName {
    const char* name;
    unsigned bit;
};

constexpr BridgeFlagName kBridgeFlagNames[] = {
    {"discover", IFBIF_DISCOVER},
    {"learn", IFBIF_LEARNING},
    {"sticky", IFBIF_STICKY},
    {"private", IFBIF_PRIVATE},
    {"stp", IFBIF_STP},
    {"edge", IFBIF_BSTP_EDGE},
    {"autoedge", IFBIF_BSTP_AUTOEDGE},
    {"ptp", IFBIF_BSTP_PTP},
    {"autoptp", IFBIF_BSTP_AUTOPTP},
    {"qinq", IFBIF_QINQ},
};

} // namespace

std::vector<std::string> bridgeMemberFlagNames()
{
    std::vector<std::string> names;
    for (const auto& flag : kBridgeFlagNames) {
        names.emplace_back(flag.name);
    }
    names.emplace_back("span");
    return names;
}

Result<std::vector<BridgeMember>> Interface::bridgeMemberState() const
{
    auto names = bridgeMembers();
    if (!names) {
        return fail(names.error().message, names.error().code);
    }
    // BRDGGIFS fills ifbreq entries; reuse it for the detail fields.
    std::vector<ifbreq> entries(names->size());
    if (!entries.empty()) {
        ifbifconf config{};
        config.ifbic_len = static_cast<std::uint32_t>(entries.size() * sizeof(ifbreq));
        config.ifbic_req = entries.data();
        if (auto result = bridgeRequest(m_name, BRDGGIFS, &config, sizeof(config), false);
            !result) {
            return fail(result.error().message, result.error().code);
        }
    }
    std::vector<BridgeMember> members;
    for (const auto& entry : entries) {
        BridgeMember member;
        member.name = entry.ifbr_ifsname;
        member.flags = entry.ifbr_ifsflags;
        member.span = (entry.ifbr_ifsflags & IFBIF_SPAN) != 0;
        member.pathCost = entry.ifbr_path_cost;
        member.priority = entry.ifbr_priority;
        member.addrMax = entry.ifbr_addrmax;
        member.addrCount = entry.ifbr_addrcnt;
        member.pvid = entry.ifbr_pvid;
        member.vlanProto = entry.ifbr_vlanproto;
        for (const auto& flag : kBridgeFlagNames) {
            if ((member.flags & flag.bit) != 0) {
                member.flagNames.emplace_back(flag.name);
            }
        }
        // Tagged VLAN set for this member.
        ifbif_vlan_req vlanRequest{};
        ::strlcpy(vlanRequest.bv_ifname, member.name.c_str(), IFNAMSIZ);
        if (auto result = bridgeRequest(m_name, BRDGGIFVLANSET, &vlanRequest,
                sizeof(vlanRequest), false);
            result) {
            for (int vid = 1; vid <= 4094; ++vid) {
                if (BRVLAN_TEST(&vlanRequest.bv_set, vid)) {
                    member.taggedVlans.push_back(static_cast<std::uint16_t>(vid));
                }
            }
        }
        members.push_back(std::move(member));
    }
    return members;
}

Result<> Interface::configureBridgeMember(const BridgeMember& member,
    const std::vector<std::pair<std::string, bool>>& flagChanges,
    bool applyTaggedVlans)
{
    for (const auto& [name, on] : flagChanges) {
        if (name == "span") {
            ifbreq request{};
            ::strlcpy(request.ifbr_ifsname, member.name.c_str(), IFNAMSIZ);
            const auto command = on ? BRDGADDS : BRDGDELS;
            if (auto result = bridgeRequest(m_name, command, &request,
                    sizeof(request), true);
                !result) {
                // Adding an existing span port / removing a non-span
                // port is not an error worth failing the apply for.
                if (result.error().code != EEXIST
                    && result.error().code != ENOENT) {
                    return result;
                }
            }
            continue;
        }
        const BridgeFlagName* flag = nullptr;
        for (const auto& candidate : kBridgeFlagNames) {
            if (name == candidate.name) {
                flag = &candidate;
                break;
            }
        }
        if (flag == nullptr) {
            return fail("unknown bridge member flag '" + name + "'");
        }
        ifbreq request{};
        ::strlcpy(request.ifbr_ifsname, member.name.c_str(), IFNAMSIZ);
        if (auto result = bridgeRequest(m_name, BRDGGIFFLGS, &request, sizeof(request), false);
            !result) {
            return result;
        }
        if (on) {
            request.ifbr_ifsflags |= flag->bit;
        } else {
            request.ifbr_ifsflags &= ~flag->bit;
        }
        if (auto result = bridgeRequest(m_name, BRDGSIFFLGS, &request, sizeof(request), true);
            !result) {
            return result;
        }
    }
    if (member.priority) {
        ifbrparam param{};
        ::strlcpy(param.ifbrp_ifname, member.name.c_str(), IFNAMSIZ);
        param.ifbrp_prio = *member.priority;
        if (auto result = bridgeRequest(m_name, BRDGSIFPRIO, &param, sizeof(param), true);
            !result) {
            return result;
        }
    }
    if (member.pathCost) {
        ifbrparam param{};
        ::strlcpy(param.ifbrp_ifname, member.name.c_str(), IFNAMSIZ);
        param.ifbrp_path_cost = *member.pathCost;
        if (auto result = bridgeRequest(m_name, BRDGSIFCOST, &param, sizeof(param), true);
            !result) {
            return result;
        }
    }
    if (member.addrMax) {
        ifbrparam param{};
        ::strlcpy(param.ifbrp_ifname, member.name.c_str(), IFNAMSIZ);
        param.ifbrp_addrmax = *member.addrMax;
        if (auto result = bridgeRequest(m_name, BRDGSIFAMAX, &param, sizeof(param), true);
            !result) {
            return result;
        }
    }
    if (member.pvid) {
        ifbrparam param{};
        ::strlcpy(param.ifbrp_ifname, member.name.c_str(), IFNAMSIZ);
        param.ifbrp_pvid = *member.pvid;
        if (auto result = bridgeRequest(m_name, BRDGSIFPVID, &param, sizeof(param), true);
            !result) {
            return result;
        }
    }
    if (member.vlanProto) {
        ifbrparam param{};
        ::strlcpy(param.ifbrp_ifname, member.name.c_str(), IFNAMSIZ);
        param.ifbrp_vlanproto = *member.vlanProto;
        if (auto result = bridgeRequest(m_name, BRDGSIFVLANPROTO, &param, sizeof(param), true);
            !result) {
            return result;
        }
    }
    if (applyTaggedVlans) {
        ifbif_vlan_req request{};
        ::strlcpy(request.bv_ifname, member.name.c_str(), IFNAMSIZ);
        request.bv_op = BRDG_VLAN_OP_SET;
        for (const auto vid : member.taggedVlans) {
            BRVLAN_SET(&request.bv_set, vid);
        }
        if (auto result = bridgeRequest(m_name, BRDGSIFVLANSET, &request, sizeof(request), true);
            !result) {
            return result;
        }
    }
    return {};
}

Result<BridgeParams> Interface::bridgeParams() const
{
    BridgeParams params;
    ifbrparam param{};
    if (auto result = bridgeRequest(m_name, BRDGGCACHE, &param, sizeof(param), false); result) {
        params.maxAddr = param.ifbrp_csize;
    }
    if (auto result = bridgeRequest(m_name, BRDGGTO, &param, sizeof(param), false); result) {
        params.timeout = param.ifbrp_ctime;
    }
    ifbropreq op{};
    if (auto result = bridgeRequest(m_name, BRDGPARAM, &op, sizeof(op), false); result) {
        params.priority = op.ifbop_priority;
        params.helloTime = op.ifbop_hellotime;
        params.forwardDelay = op.ifbop_fwddelay;
        params.maxAge = op.ifbop_maxage;
        params.holdCount = op.ifbop_holdcount;
        params.protocol = op.ifbop_protocol == 2 ? "rstp" : "stp";
    }
    if (auto result = bridgeRequest(m_name, BRDGGFLAGS, &param, sizeof(param), false); result) {
        params.vlanFilter = (param.ifbrp_flags & IFBRF_VLANFILTER) != 0;
        params.defaultQinq = (param.ifbrp_flags & IFBRF_DEFQINQ) != 0;
    }
    if (auto result = bridgeRequest(m_name, BRDGGDEFPVID, &param, sizeof(param), false); result) {
        params.defaultPvid = param.ifbrp_defpvid;
    }
    return params;
}

Result<> Interface::setBridgeParams(const BridgeParams& params)
{
    if (params.maxAddr) {
        ifbrparam param{};
        param.ifbrp_csize = *params.maxAddr;
        if (auto r = bridgeRequest(m_name, BRDGSCACHE, &param, sizeof(param), true); !r) return r;
    }
    if (params.timeout) {
        ifbrparam param{};
        param.ifbrp_ctime = *params.timeout;
        if (auto r = bridgeRequest(m_name, BRDGSTO, &param, sizeof(param), true); !r) return r;
    }
    if (params.priority) {
        ifbrparam param{};
        param.ifbrp_prio = *params.priority;
        if (auto r = bridgeRequest(m_name, BRDGSPRI, &param, sizeof(param), true); !r) return r;
    }
    if (params.protocol) {
        ifbrparam param{};
        if (*params.protocol == "stp") {
            param.ifbrp_proto = 0;
        } else if (*params.protocol == "rstp") {
            param.ifbrp_proto = 2;
        } else {
            return fail("unknown bridge protocol '" + *params.protocol
                + "' (stp, rstp)");
        }
        if (auto r = bridgeRequest(m_name, BRDGSPROTO, &param, sizeof(param), true); !r) return r;
    }
    if (params.helloTime) {
        ifbrparam param{};
        param.ifbrp_hellotime = *params.helloTime;
        if (auto r = bridgeRequest(m_name, BRDGSHT, &param, sizeof(param), true); !r) return r;
    }
    if (params.forwardDelay) {
        ifbrparam param{};
        param.ifbrp_fwddelay = *params.forwardDelay;
        if (auto r = bridgeRequest(m_name, BRDGSFD, &param, sizeof(param), true); !r) return r;
    }
    if (params.maxAge) {
        ifbrparam param{};
        param.ifbrp_maxage = *params.maxAge;
        if (auto r = bridgeRequest(m_name, BRDGSMA, &param, sizeof(param), true); !r) return r;
    }
    if (params.holdCount) {
        ifbrparam param{};
        param.ifbrp_txhc = *params.holdCount;
        if (auto r = bridgeRequest(m_name, BRDGSTXHC, &param, sizeof(param), true); !r) return r;
    }
    if (params.vlanFilter || params.defaultQinq) {
        ifbrparam param{};
        if (auto r = bridgeRequest(m_name, BRDGGFLAGS, &param, sizeof(param), false); !r) return r;
        if (params.vlanFilter) {
            if (*params.vlanFilter) {
                param.ifbrp_flags |= IFBRF_VLANFILTER;
            } else {
                param.ifbrp_flags &= ~IFBRF_VLANFILTER;
            }
        }
        if (params.defaultQinq) {
            if (*params.defaultQinq) {
                param.ifbrp_flags |= IFBRF_DEFQINQ;
            } else {
                param.ifbrp_flags &= ~IFBRF_DEFQINQ;
            }
        }
        if (auto r = bridgeRequest(m_name, BRDGSFLAGS, &param, sizeof(param), true); !r) return r;
    }
    if (params.defaultPvid) {
        ifbrparam param{};
        param.ifbrp_defpvid = *params.defaultPvid;
        if (auto r = bridgeRequest(m_name, BRDGSDEFPVID, &param, sizeof(param), true); !r) return r;
    }
    return {};
}

Result<> Interface::addBridgeStaticAddress(const BridgeStaticAddress& entry)
{
    ifbareq request{};
    ::strlcpy(request.ifba_ifsname, entry.member.c_str(), IFNAMSIZ);
    std::memcpy(request.ifba_dst, entry.mac.data(), entry.mac.size());
    request.ifba_vlan = entry.vlan;
    request.ifba_flags = IFBAF_STATIC;
    return bridgeRequest(m_name, BRDGSADDR, &request, sizeof(request), true);
}

Result<> Interface::removeBridgeStaticAddress(const BridgeStaticAddress& entry)
{
    ifbareq request{};
    ::strlcpy(request.ifba_ifsname, entry.member.c_str(), IFNAMSIZ);
    std::memcpy(request.ifba_dst, entry.mac.data(), entry.mac.size());
    request.ifba_vlan = entry.vlan;
    return bridgeRequest(m_name, BRDGDADDR, &request, sizeof(request), true);
}

Result<std::vector<BridgeCacheEntry>> Interface::bridgeAddressCache() const
{
    // BRDGRTS returns the whole address cache in an ifbaconf buffer;
    // grow until it fits, like ifconfig's bridge_addresses().
    std::vector<ifbareq> entries(256);
    for (;;) {
        ifbaconf config{};
        config.ifbac_len =
            static_cast<std::uint32_t>(entries.size() * sizeof(ifbareq));
        config.ifbac_req = entries.data();
        if (auto result = bridgeRequest(m_name, BRDGRTS, &config,
                sizeof(config), false); !result) {
            return fail(result.error().message, result.error().code);
        }
        const std::size_t count = config.ifbac_len / sizeof(ifbareq);
        if (count < entries.size()) {
            entries.resize(count);
            break;
        }
        entries.resize(entries.size() * 2);
    }
    std::vector<BridgeCacheEntry> cache;
    for (const auto& entry : entries) {
        BridgeCacheEntry parsed;
        parsed.member = entry.ifba_ifsname;
        std::memcpy(parsed.mac.data(), entry.ifba_dst, parsed.mac.size());
        parsed.vlan = entry.ifba_vlan;
        parsed.isStatic = (entry.ifba_flags & IFBAF_STATIC) != 0;
        parsed.sticky = (entry.ifba_flags & IFBAF_STICKY) != 0;
        parsed.expire = entry.ifba_expire;
        cache.push_back(parsed);
    }
    return cache;
}

Result<std::vector<BridgeStaticAddress>> Interface::bridgeStaticAddresses() const
{
    auto cache = bridgeAddressCache();
    if (!cache) {
        return fail(cache.error().message, cache.error().code);
    }
    std::vector<BridgeStaticAddress> addresses;
    for (const auto& entry : *cache) {
        if (!entry.isStatic) {
            continue;
        }
        BridgeStaticAddress address;
        address.member = entry.member;
        address.mac = entry.mac;
        address.vlan = entry.vlan;
        addresses.push_back(address);
    }
    return addresses;
}

Result<LaggOptions> Interface::laggOptions() const
{
    auto fd = controlSocket(AF_INET);
    if (!fd) {
        return fail(errnoError("socket").message, errno);
    }
    LaggOptions options;
    lagg_reqflags flags{};
    ::strlcpy(flags.rf_ifname, m_name.c_str(), IFNAMSIZ);
    if (::ioctl(fd.get(), SIOCGLAGGFLAGS, &flags) < 0) {
        return fail(errnoError("SIOCGLAGGFLAGS " + m_name).message, errno);
    }
    if ((flags.rf_flags & LAGG_F_HASHL2) != 0) options.hash.emplace_back("l2");
    if ((flags.rf_flags & LAGG_F_HASHL3) != 0) options.hash.emplace_back("l3");
    if ((flags.rf_flags & LAGG_F_HASHL4) != 0) options.hash.emplace_back("l4");
    lagg_reqopts opts{};
    ::strlcpy(opts.ro_ifname, m_name.c_str(), IFNAMSIZ);
    if (::ioctl(fd.get(), SIOCGLAGGOPTS, &opts) < 0) {
        return fail(errnoError("SIOCGLAGGOPTS " + m_name).message, errno);
    }
    options.useFlowid = (opts.ro_opts & LAGG_OPT_USE_FLOWID) != 0;
    options.useNuma = (opts.ro_opts & LAGG_OPT_USE_NUMA) != 0;
    options.lacpStrict = (opts.ro_opts & LAGG_OPT_LACP_STRICT) != 0;
    options.lacpFastTimeout = (opts.ro_opts & LAGG_OPT_LACP_TIMEOUT) != 0;
    options.lacpTxTest = (opts.ro_opts & LAGG_OPT_LACP_TXTEST) != 0;
    options.lacpRxTest = (opts.ro_opts & LAGG_OPT_LACP_RXTEST) != 0;
    options.flowidShift = opts.ro_flowid_shift;
    options.rrLimit = opts.ro_bkt;
    options.activePorts = opts.ro_active;
    options.flapping = opts.ro_flapping;
    return options;
}

Result<> Interface::setLaggOptions(const LaggOptions& options,
    const std::vector<std::pair<std::string, bool>>& optionChanges,
    bool applyHash, bool applyFlowidShift, bool applyRrLimit)
{
    auto fd = controlSocket(AF_INET);
    if (!fd) {
        return fail(errnoError("socket").message, errno);
    }
    if (applyHash) {
        lagg_reqflags flags{};
        ::strlcpy(flags.rf_ifname, m_name.c_str(), IFNAMSIZ);
        for (const auto& layer : options.hash) {
            if (layer == "l2") {
                flags.rf_flags |= LAGG_F_HASHL2;
            } else if (layer == "l3") {
                flags.rf_flags |= LAGG_F_HASHL3;
            } else if (layer == "l4") {
                flags.rf_flags |= LAGG_F_HASHL4;
            } else {
                return fail("unknown lagg hash layer '" + layer
                    + "' (l2, l3, l4)");
            }
        }
        if (::ioctl(fd.get(), SIOCSLAGGHASH, &flags) < 0) {
            return fail(errnoError("SIOCSLAGGHASH " + m_name).message, errno);
        }
    }
    struct OptionName { const char* name; int bit; };
    constexpr OptionName kOptions[] = {
        {"use-flowid", LAGG_OPT_USE_FLOWID},
        {"use-numa", LAGG_OPT_USE_NUMA},
        {"lacp-strict", LAGG_OPT_LACP_STRICT},
        {"lacp-fast-timeout", LAGG_OPT_LACP_TIMEOUT},
        {"lacp-txtest", LAGG_OPT_LACP_TXTEST},
        {"lacp-rxtest", LAGG_OPT_LACP_RXTEST},
    };
    for (const auto& [name, on] : optionChanges) {
        int bit = 0;
        for (const auto& candidate : kOptions) {
            if (name == candidate.name) {
                bit = candidate.bit;
                break;
            }
        }
        if (bit == 0) {
            return fail("unknown lagg option '" + name + "'");
        }
        lagg_reqopts opts{};
        ::strlcpy(opts.ro_ifname, m_name.c_str(), IFNAMSIZ);
        // Negative option id disables (net/if_lagg.h).
        opts.ro_opts = on ? bit : -bit;
        if (::ioctl(fd.get(), SIOCSLAGGOPTS, &opts) < 0) {
            return fail(errnoError("SIOCSLAGGOPTS " + m_name + " " + name).message,
                errno);
        }
    }
    if (applyFlowidShift) {
        lagg_reqopts opts{};
        ::strlcpy(opts.ro_ifname, m_name.c_str(), IFNAMSIZ);
        opts.ro_opts = LAGG_OPT_FLOWIDSHIFT;
        opts.ro_flowid_shift = options.flowidShift;
        if (::ioctl(fd.get(), SIOCSLAGGOPTS, &opts) < 0) {
            return fail(errnoError("SIOCSLAGGOPTS " + m_name
                + " flowid-shift").message, errno);
        }
    }
    if (applyRrLimit) {
        lagg_reqopts opts{};
        ::strlcpy(opts.ro_ifname, m_name.c_str(), IFNAMSIZ);
        opts.ro_opts = LAGG_OPT_RR_LIMIT;
        opts.ro_bkt = options.rrLimit;
        if (::ioctl(fd.get(), SIOCSLAGGOPTS, &opts) < 0) {
            return fail(errnoError("SIOCSLAGGOPTS " + m_name
                + " rr-limit").message, errno);
        }
    }
    return {};
}

namespace {

Result<int> gifGreOptionBits(const std::string& name, unsigned long command)
{
    auto fd = controlSocket(AF_INET);
    if (!fd) {
        return fail(errnoError("socket").message, errno);
    }
    int opts = 0;
    ifreq ifr{};
    fillName(ifr, name);
    ifr.ifr_data = reinterpret_cast<caddr_t>(&opts);
    if (::ioctl(fd.get(), command, &ifr) < 0) {
        return fail(errnoError("gif/gre options " + name).message, errno);
    }
    return opts;
}

Result<> setGifGreOptionBits(const std::string& name, unsigned long getCommand,
    unsigned long setCommand, int bit, bool on)
{
    auto current = gifGreOptionBits(name, getCommand);
    if (!current) {
        return fail(current.error().message, current.error().code);
    }
    int opts = on ? (*current | bit) : (*current & ~bit);
    auto fd = controlSocket(AF_INET);
    if (!fd) {
        return fail(errnoError("socket").message, errno);
    }
    ifreq ifr{};
    fillName(ifr, name);
    ifr.ifr_data = reinterpret_cast<caddr_t>(&opts);
    if (::ioctl(fd.get(), setCommand, &ifr) < 0) {
        return fail(errnoError("gif/gre options " + name).message, errno);
    }
    return {};
}

} // namespace

Result<std::vector<std::string>> Interface::gifOptions() const
{
    auto bits = gifGreOptionBits(m_name, GIFGOPTS);
    if (!bits) {
        return fail(bits.error().message, bits.error().code);
    }
    std::vector<std::string> options;
#ifdef GIF_NOCLAMP
    if ((*bits & GIF_NOCLAMP) != 0) options.emplace_back("noclamp");
#endif
#ifdef GIF_IGNORE_SOURCE
    if ((*bits & GIF_IGNORE_SOURCE) != 0) options.emplace_back("ignore-source");
#endif
    return options;
}

Result<> Interface::setGifOption(const std::string& name, bool on)
{
#ifdef GIF_NOCLAMP
    if (name == "noclamp") {
        return setGifGreOptionBits(m_name, GIFGOPTS, GIFSOPTS, GIF_NOCLAMP, on);
    }
#endif
#ifdef GIF_IGNORE_SOURCE
    if (name == "ignore-source") {
        return setGifGreOptionBits(m_name, GIFGOPTS, GIFSOPTS,
            GIF_IGNORE_SOURCE, on);
    }
#endif
    return fail("unknown gif option '" + name + "' (noclamp, ignore-source)");
}

Result<std::uint32_t> Interface::greKey() const
{
    auto fd = controlSocket(AF_INET);
    if (!fd) {
        return fail(errnoError("socket").message, errno);
    }
    std::uint32_t key = 0;
    ifreq ifr{};
    fillName(ifr, m_name);
    ifr.ifr_data = reinterpret_cast<caddr_t>(&key);
    if (::ioctl(fd.get(), GREGKEY, &ifr) < 0) {
        return fail(errnoError("GREGKEY " + m_name).message, errno);
    }
    return key;
}

Result<> Interface::setGreKey(std::uint32_t key)
{
    auto fd = controlSocket(AF_INET);
    if (!fd) {
        return fail(errnoError("socket").message, errno);
    }
    ifreq ifr{};
    fillName(ifr, m_name);
    ifr.ifr_data = reinterpret_cast<caddr_t>(&key);
    if (::ioctl(fd.get(), GRESKEY, &ifr) < 0) {
        return fail(errnoError("GRESKEY " + m_name).message, errno);
    }
    return {};
}

Result<std::string> Interface::greProtocol() const
{
    auto fd = controlSocket(AF_INET);
    if (!fd) {
        return fail(errnoError("socket").message, errno);
    }
    ifreq ifr{};
    fillName(ifr, m_name);
    if (::ioctl(fd.get(), GREGPROTO, &ifr) < 0) {
        return fail(errnoError("GREGPROTO " + m_name).message, errno);
    }
    return ifr.ifr_flags == IPPROTO_MOBILE ? "mobile" : "gre";
}

Result<> Interface::setGreProtocol(const std::string& protocol)
{
    auto fd = controlSocket(AF_INET);
    if (!fd) {
        return fail(errnoError("socket").message, errno);
    }
    ifreq ifr{};
    fillName(ifr, m_name);
    if (protocol == "gre") {
        ifr.ifr_flags = IPPROTO_GRE;
    } else if (protocol == "mobile") {
        ifr.ifr_flags = IPPROTO_MOBILE;
    } else {
        return fail("unknown gre protocol '" + protocol + "' (gre, mobile)");
    }
    if (::ioctl(fd.get(), GRESPROTO, &ifr) < 0) {
        return fail(errnoError("GRESPROTO " + m_name).message, errno);
    }
    return {};
}

Result<std::vector<std::string>> Interface::greOptions() const
{
    auto bits = gifGreOptionBits(m_name, GREGOPTS);
    if (!bits) {
        return fail(bits.error().message, bits.error().code);
    }
    std::vector<std::string> options;
#ifdef GRE_ENABLE_CSUM
    if ((*bits & GRE_ENABLE_CSUM) != 0) options.emplace_back("checksum");
#endif
#ifdef GRE_ENABLE_SEQ
    if ((*bits & GRE_ENABLE_SEQ) != 0) options.emplace_back("sequence");
#endif
    return options;
}

Result<> Interface::setGreOption(const std::string& name, bool on)
{
#ifdef GRE_ENABLE_CSUM
    if (name == "checksum") {
        return setGifGreOptionBits(m_name, GREGOPTS, GRESOPTS,
            GRE_ENABLE_CSUM, on);
    }
#endif
#ifdef GRE_ENABLE_SEQ
    if (name == "sequence") {
        return setGifGreOptionBits(m_name, GREGOPTS, GRESOPTS,
            GRE_ENABLE_SEQ, on);
    }
#endif
    return fail("unknown gre option '" + name + "' (checksum, sequence)");
}

namespace {

Result<> vxlanCommand(const std::string& name, ifvxlancmd& command)
{
    auto fd = controlSocket(AF_LOCAL);
    if (!fd) {
        return fail(errnoError("socket").message, errno);
    }
    ifdrv drv{};
    ::strlcpy(drv.ifd_name, name.c_str(), IFNAMSIZ);
    drv.ifd_cmd = VXLAN_CMD_SET_CONFIG;
    drv.ifd_len = sizeof(command);
    drv.ifd_data = &command;
    if (::ioctl(fd.get(), SIOCSDRVSPEC, &drv) < 0) {
        return fail(errnoError("SIOCSDRVSPEC vxlan " + name).message, errno);
    }
    return {};
}

void fillVxlanSockaddr(ifvxlancmd& command, const Address& address)
{
    if (address.family == AF_INET) {
        command.vxlcmd_sa.in4.sin_family = AF_INET;
        command.vxlcmd_sa.in4.sin_len = sizeof(sockaddr_in);
        std::memcpy(&command.vxlcmd_sa.in4.sin_addr, address.bytes.data(), 4);
    } else {
        command.vxlcmd_sa.in6.sin6_family = AF_INET6;
        command.vxlcmd_sa.in6.sin6_len = sizeof(sockaddr_in6);
        std::memcpy(&command.vxlcmd_sa.in6.sin6_addr, address.bytes.data(), 16);
    }
}

std::optional<Address> vxlanSockaddr(const sockaddr& sa)
{
    Address address;
    if (sa.sa_family == AF_INET) {
        const auto& in = reinterpret_cast<const sockaddr_in&>(sa);
        if (in.sin_addr.s_addr == 0) {
            return std::nullopt;
        }
        address.family = AF_INET;
        address.prefixLength = 32;
        std::memcpy(address.bytes.data(), &in.sin_addr, 4);
        return address;
    }
    if (sa.sa_family == AF_INET6) {
        const auto& in6 = reinterpret_cast<const sockaddr_in6&>(sa);
        address.family = AF_INET6;
        address.prefixLength = 128;
        std::memcpy(address.bytes.data(), &in6.sin6_addr, 16);
        return address;
    }
    return std::nullopt;
}

} // namespace

Result<VxlanConfig> Interface::vxlanConfig() const
{
    auto fd = controlSocket(AF_LOCAL);
    if (!fd) {
        return fail(errnoError("socket").message, errno);
    }
    ifvxlancfg config{};
    ifdrv drv{};
    ::strlcpy(drv.ifd_name, m_name.c_str(), IFNAMSIZ);
    drv.ifd_cmd = VXLAN_CMD_GET_CONFIG;
    drv.ifd_len = sizeof(config);
    drv.ifd_data = &config;
    if (::ioctl(fd.get(), SIOCGDRVSPEC, &drv) < 0) {
        return fail(errnoError("SIOCGDRVSPEC vxlan " + m_name).message, errno);
    }
    VxlanConfig result;
    result.vni = config.vxlc_vni;
    result.local = vxlanSockaddr(
        reinterpret_cast<const sockaddr&>(config.vxlc_local_sa));
    result.remote = vxlanSockaddr(
        reinterpret_cast<const sockaddr&>(config.vxlc_remote_sa));
    result.localPort = config.vxlc_local_port;
    result.remotePort = config.vxlc_remote_port;
    result.portRangeLow = config.vxlc_port_min;
    result.portRangeHigh = config.vxlc_port_max;
    result.ftableTimeout = config.vxlc_ftable_timeout;
    result.ftableMax = config.vxlc_ftable_max;
    result.ftableCount = config.vxlc_ftable_cnt;
    result.ttl = config.vxlc_ttl;
    result.learn = config.vxlc_learn != 0;
    result.multicastInterface = config.vxlc_mc_ifname;
    return result;
}

Result<> Interface::setVxlanConfig(const VxlanConfig& config,
    const std::vector<std::string>& fields)
{
    for (const auto& field : fields) {
        ifvxlancmd command{};
        if (field == "vni") {
            command.vxlcmd_cmd = VXLAN_CMD_SET_VNI;
            command.vxlcmd_vni = config.vni;
        } else if (field == "local") {
            command.vxlcmd_cmd = VXLAN_CMD_SET_LOCAL_ADDR;
            if (config.local) fillVxlanSockaddr(command, *config.local);
        } else if (field == "remote") {
            command.vxlcmd_cmd = VXLAN_CMD_SET_REMOTE_ADDR;
            if (config.remote) fillVxlanSockaddr(command, *config.remote);
        } else if (field == "local-port") {
            command.vxlcmd_cmd = VXLAN_CMD_SET_LOCAL_PORT;
            command.vxlcmd_port = config.localPort;
        } else if (field == "remote-port") {
            command.vxlcmd_cmd = VXLAN_CMD_SET_REMOTE_PORT;
            command.vxlcmd_port = config.remotePort;
        } else if (field == "port-range") {
            command.vxlcmd_cmd = VXLAN_CMD_SET_PORT_RANGE;
            command.vxlcmd_port_min = config.portRangeLow;
            command.vxlcmd_port_max = config.portRangeHigh;
        } else if (field == "ftable-timeout") {
            command.vxlcmd_cmd = VXLAN_CMD_SET_FTABLE_TIMEOUT;
            command.vxlcmd_ftable_timeout = config.ftableTimeout;
        } else if (field == "ftable-max") {
            command.vxlcmd_cmd = VXLAN_CMD_SET_FTABLE_MAX;
            command.vxlcmd_ftable_max = config.ftableMax;
        } else if (field == "multicast-interface") {
            command.vxlcmd_cmd = VXLAN_CMD_SET_MULTICAST_IF;
            ::strlcpy(command.vxlcmd_ifname, config.multicastInterface.c_str(),
                IFNAMSIZ);
        } else if (field == "ttl") {
            command.vxlcmd_cmd = VXLAN_CMD_SET_TTL;
            command.vxlcmd_ttl = config.ttl;
        } else if (field == "learn") {
            command.vxlcmd_cmd = VXLAN_CMD_SET_LEARN;
            command.vxlcmd_learn = config.learn ? 1 : 0;
        } else {
            return fail("unknown vxlan field '" + field + "'");
        }
        if (auto result = vxlanCommand(m_name, command); !result) {
            return result;
        }
    }
    return {};
}

Result<> Interface::addVxlanFtableEntry(
    const std::array<std::uint8_t, 6>& mac, const Address& remote)
{
    ifvxlancmd command{};
    command.vxlcmd_cmd = VXLAN_CMD_FTABLE_ENTRY_ADD;
    std::memcpy(command.vxlcmd_mac, mac.data(), mac.size());
    fillVxlanSockaddr(command, remote);
    return vxlanCommand(m_name, command);
}

Result<> Interface::removeVxlanFtableEntry(
    const std::array<std::uint8_t, 6>& mac, const Address& remote)
{
    ifvxlancmd command{};
    command.vxlcmd_cmd = VXLAN_CMD_FTABLE_ENTRY_REM;
    std::memcpy(command.vxlcmd_mac, mac.data(), mac.size());
    fillVxlanSockaddr(command, remote);
    return vxlanCommand(m_name, command);
}

Result<GeneveConfig> Interface::geneveConfig() const
{
    auto fd = netlinkSocket();
    if (!fd) {
        return std::unexpected(errnoError("netlink socket"));
    }
    NetlinkMessage message;
    message.init(RTM_GETLINK, NLM_F_DUMP, 1);
    // ifconfig geneve_status_nl sends no ACK request flag; the dump
    // reply itself is the answer. Clear NLM_F_ACK set by init().
    message.header->nlmsg_flags &= ~NLM_F_ACK;
    message.addString(IFLA_IFNAME, m_name);
    sockaddr_nl kernel{};
    kernel.nl_family = AF_NETLINK;
    if (::sendto(fd.get(), message.buffer.data(), message.header->nlmsg_len, 0,
            reinterpret_cast<sockaddr*>(&kernel), sizeof(kernel)) < 0) {
        return std::unexpected(errnoError("netlink send geneve " + m_name));
    }
    GeneveConfig config;
    bool found = false;
    std::array<std::uint8_t, 16384> reply{};
    for (;;) {
        const auto length = ::recv(fd.get(), reply.data(), reply.size(), 0);
        if (length < 0) {
            if (errno == EINTR) {
                continue;
            }
            return std::unexpected(errnoError("netlink recv geneve " + m_name));
        }
        int remaining = static_cast<int>(length);
        for (auto* msg = reinterpret_cast<nlmsghdr*>(reply.data());
             NLMSG_OK(msg, remaining); msg = NLMSG_NEXT(msg, remaining)) {
            if (msg->nlmsg_type == NLMSG_DONE) {
                if (!found) {
                    return fail("geneve " + m_name
                        + ": no geneve linkinfo in netlink reply");
                }
                return config;
            }
            if (msg->nlmsg_type == NLMSG_ERROR) {
                const auto* error =
                    reinterpret_cast<const nlmsgerr*>(NLMSG_DATA(msg));
                if (error->error != 0) {
                    return fail("geneve " + m_name + ": "
                        + std::strerror(-error->error), -error->error);
                }
                continue;
            }
            if (msg->nlmsg_type != RTM_NEWLINK) {
                continue;
            }
            const auto* info =
                reinterpret_cast<const ifinfomsg*>(NLMSG_DATA(msg));
            const auto* attrsStart =
                reinterpret_cast<const std::uint8_t*>(info)
                + NLA_ALIGN(sizeof(ifinfomsg));
            const auto attrsLength = static_cast<std::size_t>(msg->nlmsg_len)
                - NLMSG_HDRLEN - NLA_ALIGN(sizeof(ifinfomsg));
            for (const auto& attr : parseAttrs(attrsStart, attrsLength)) {
                if (attr.type == IFLA_IFNAME) {
                    const std::string name(
                        reinterpret_cast<const char*>(attr.data),
                        attr.length > 0 ? attr.length - 1 : 0);
                    if (name != m_name) {
                        found = false;
                    }
                    continue;
                }
                if (attr.type != IFLA_LINKINFO) {
                    continue;
                }
                for (const auto& linkinfo : parseAttrs(attr.data, attr.length)) {
                    if (linkinfo.type == IFLA_INFO_KIND) {
                        const std::string kind(
                            reinterpret_cast<const char*>(linkinfo.data),
                            linkinfo.length > 0 ? linkinfo.length - 1 : 0);
                        if (kind != "geneve") {
                            continue;
                        }
                        found = true;
                    }
                    if (linkinfo.type != IFLA_INFO_DATA) {
                        continue;
                    }
                    for (const auto& field
                         : parseAttrs(linkinfo.data, linkinfo.length)) {
                        switch (field.type) {
                        case IFLA_GENEVE_ID:
                            if (auto v = attrValue<std::uint32_t>(field);
                                v && *v < GENEVE_VNI_MAX) {
                                config.vni = *v;
                            }
                            break;
                        case IFLA_GENEVE_PROTOCOL:
                            if (auto v = attrValue<std::uint16_t>(field)) {
                                config.mode = *v == GENEVE_PROTO_INHERIT
                                    ? "l3" : "l2";
                            }
                            break;
                        case IFLA_GENEVE_LOCAL:
                            config.local = attrIp(field);
                            break;
                        case IFLA_GENEVE_REMOTE:
                            config.remote = attrIp(field);
                            config.remoteIsGroup = config.remote
                                && isMulticastAddress(*config.remote);
                            break;
                        case IFLA_GENEVE_LOCAL_PORT:
                            config.localPort =
                                attrValue<std::uint16_t>(field).value_or(0);
                            break;
                        case IFLA_GENEVE_PORT:
                            config.remotePort =
                                attrValue<std::uint16_t>(field).value_or(0);
                            break;
                        case IFLA_GENEVE_PORT_RANGE:
                            if (field.length
                                >= sizeof(ifla_geneve_port_range)) {
                                ifla_geneve_port_range range{};
                                std::memcpy(&range, field.data, sizeof(range));
                                config.portRangeLow = range.low;
                                config.portRangeHigh = range.high;
                            }
                            break;
                        case IFLA_GENEVE_DF:
                            if (auto v = attrValue<std::uint8_t>(field)) {
                                config.df = *v == IFLA_GENEVE_DF_SET ? "set"
                                    : *v == IFLA_GENEVE_DF_UNSET ? "unset"
                                    : "inherit";
                            }
                            break;
                        case IFLA_GENEVE_TTL:
                            config.ttl =
                                attrValue<std::uint8_t>(field).value_or(0);
                            break;
                        case IFLA_GENEVE_TTL_INHERIT:
                            config.ttlInherit =
                                attrValue<std::uint8_t>(field).value_or(0) != 0;
                            break;
                        case IFLA_GENEVE_DSCP_INHERIT:
                            config.dscpInherit =
                                attrValue<std::uint8_t>(field).value_or(0) != 0;
                            break;
                        case IFLA_GENEVE_COLLECT_METADATA:
                            config.external =
                                attrValue<std::uint8_t>(field).value_or(0) != 0;
                            break;
                        case IFLA_GENEVE_FTABLE_LEARN:
                            config.learn =
                                attrValue<std::uint8_t>(field).value_or(0) != 0;
                            break;
                        case IFLA_GENEVE_FTABLE_MAX:
                            config.ftableMax =
                                attrValue<std::uint32_t>(field).value_or(0);
                            break;
                        case IFLA_GENEVE_FTABLE_TIMEOUT:
                            config.ftableTimeout =
                                attrValue<std::uint32_t>(field).value_or(0);
                            break;
                        case IFLA_GENEVE_FTABLE_COUNT:
                            config.ftableCount =
                                attrValue<std::uint32_t>(field).value_or(0);
                            break;
                        case IFLA_GENEVE_FTABLE_NOSPACE_CNT:
                            config.ftableNospace =
                                attrValue<std::uint32_t>(field).value_or(0);
                            break;
                        case IFLA_GENEVE_FTABLE_LOCK_UP_FAIL_CNT:
                            config.ftableLockUpgradeFailed =
                                attrValue<std::uint32_t>(field).value_or(0);
                            break;
                        case IFLA_GENEVE_MC_IFNAME:
                            config.multicastInterface.assign(
                                reinterpret_cast<const char*>(field.data),
                                field.length > 0 ? field.length - 1 : 0);
                            break;
                        case IFLA_GENEVE_TXCSUM_CNT:
                            config.txcsumCount =
                                attrValue<std::uint64_t>(field).value_or(0);
                            break;
                        case IFLA_GENEVE_TSO_CNT:
                            config.tsoCount =
                                attrValue<std::uint64_t>(field).value_or(0);
                            break;
                        case IFLA_GENEVE_RXCSUM_CNT:
                            config.rxcsumCount =
                                attrValue<std::uint64_t>(field).value_or(0);
                            break;
                        default:
                            break;
                        }
                    }
                }
            }
        }
    }
}

Result<> Interface::setGeneveConfig(const GeneveConfig& config,
    const std::vector<std::string>& fields)
{
    if (fields.empty()) {
        return {};
    }
    auto fd = netlinkSocket();
    if (!fd) {
        return fail(errnoError("netlink socket").message, errno);
    }
    NetlinkMessage message;
    message.init(RTM_NEWLINK, 0, 1);
    message.addString(IFLA_IFNAME, m_name);
    const auto linkinfo = message.addNested(IFLA_LINKINFO);
    message.addString(IFLA_INFO_KIND, "geneve");
    const auto data = message.addNested(IFLA_INFO_DATA);
    for (const auto& field : fields) {
        if (field == "vni") {
            if (!config.vni || *config.vni >= GENEVE_VNI_MAX) {
                return fail("geneve " + m_name + ": vni out of range");
            }
            message.addU32(IFLA_GENEVE_ID, *config.vni);
        } else if (field == "local") {
            if (!config.local || isMulticastAddress(*config.local)) {
                return fail("geneve " + m_name
                    + ": local address cannot be multicast");
            }
            message.addIp(IFLA_GENEVE_LOCAL, *config.local);
        } else if (field == "remote") {
            if (!config.remote || isMulticastAddress(*config.remote)) {
                return fail("geneve " + m_name
                    + ": remote address cannot be multicast (use group)");
            }
            message.addIp(IFLA_GENEVE_REMOTE, *config.remote);
        } else if (field == "group") {
            if (!config.remote || !isMulticastAddress(*config.remote)) {
                return fail("geneve " + m_name
                    + ": group address must be multicast");
            }
            message.addIp(IFLA_GENEVE_REMOTE, *config.remote);
        } else if (field == "local-port") {
            message.addU16(IFLA_GENEVE_LOCAL_PORT, config.localPort);
        } else if (field == "remote-port") {
            message.addU16(IFLA_GENEVE_PORT, config.remotePort);
        } else if (field == "port-range") {
            if (config.portRangeHigh < config.portRangeLow) {
                return fail("geneve " + m_name + ": invalid port range");
            }
            ifla_geneve_port_range range{};
            range.low = config.portRangeLow;
            range.high = config.portRangeHigh;
            message.addAttr(IFLA_GENEVE_PORT_RANGE, &range, sizeof(range));
        } else if (field == "ftable-timeout") {
            message.addU32(IFLA_GENEVE_FTABLE_TIMEOUT, config.ftableTimeout);
        } else if (field == "ftable-max") {
            message.addU32(IFLA_GENEVE_FTABLE_MAX, config.ftableMax);
        } else if (field == "multicast-interface") {
            message.addString(IFLA_GENEVE_MC_IFNAME,
                config.multicastInterface);
        } else if (field == "df") {
            std::uint8_t df = IFLA_GENEVE_DF_INHERIT;
            if (config.df == "set") {
                df = IFLA_GENEVE_DF_SET;
            } else if (config.df == "unset") {
                df = IFLA_GENEVE_DF_UNSET;
            } else if (config.df != "inherit") {
                return fail("geneve " + m_name + ": unknown df '"
                    + config.df + "' (set, unset, inherit)");
            }
            message.addU8(IFLA_GENEVE_DF, df);
        } else if (field == "ttl") {
            message.addU8(IFLA_GENEVE_TTL, config.ttl);
            message.addBool(IFLA_GENEVE_TTL_INHERIT, false);
        } else if (field == "ttl-inherit") {
            message.addBool(IFLA_GENEVE_TTL_INHERIT, config.ttlInherit);
        } else if (field == "dscp-inherit") {
            message.addBool(IFLA_GENEVE_DSCP_INHERIT, config.dscpInherit);
        } else if (field == "learn") {
            message.addBool(IFLA_GENEVE_FTABLE_LEARN, config.learn);
        } else if (field == "external") {
            message.addBool(IFLA_GENEVE_COLLECT_METADATA, config.external);
        } else {
            return fail("geneve " + m_name + ": unknown field '" + field + "'");
        }
    }
    message.endNested(data);
    message.endNested(linkinfo);
    return netlinkSendAck(fd, message, "geneve set " + m_name);
}

Result<std::vector<CarpVhid>> Interface::carpVhids() const
{
    auto fd = controlSocket(AF_INET);
    if (!fd) {
        return fail(errnoError("socket").message, errno);
    }
    std::vector<carpreq> requests(CARP_MAXVHID);
    requests[0].carpr_count = CARP_MAXVHID;
    ifreq ifr{};
    fillName(ifr, m_name);
    ifr.ifr_data = reinterpret_cast<caddr_t>(requests.data());
    if (::ioctl(fd.get(), SIOCGVH, &ifr) < 0) {
        if (errno == ENXIO || errno == EOPNOTSUPP) {
            return std::vector<CarpVhid>{};
        }
        return fail(errnoError("SIOCGVH " + m_name).message, errno);
    }
    std::vector<CarpVhid> vhids;
    const int count = requests[0].carpr_count;
    for (int i = 0; i < count && i < CARP_MAXVHID; ++i) {
        CarpVhid vhid;
        vhid.vhid = requests[i].carpr_vhid;
        vhid.advBase = requests[i].carpr_advbase;
        vhid.advSkew = requests[i].carpr_advskew;
        vhid.state = requests[i].carpr_state == CARP_MASTER ? "master"
            : requests[i].carpr_state == CARP_BACKUP ? "backup" : "init";
        vhids.push_back(vhid);
    }
    return vhids;
}

Result<> Interface::setCarpVhid(const CarpVhid& vhid)
{
    auto fd = controlSocket(AF_INET);
    if (!fd) {
        return fail(errnoError("socket").message, errno);
    }
    carpreq request{};
    request.carpr_count = 1;
    request.carpr_vhid = vhid.vhid;
    request.carpr_advbase = vhid.advBase;
    request.carpr_advskew = vhid.advSkew;
    if (vhid.state == "master") {
        request.carpr_state = CARP_MASTER;
    } else if (vhid.state == "backup") {
        request.carpr_state = CARP_BACKUP;
    } else {
        request.carpr_state = CARP_INIT;
    }
    if (!vhid.password.empty()) {
        ::strlcpy(reinterpret_cast<char*>(request.carpr_key),
            vhid.password.c_str(), CARP_KEY_LEN);
    }
    ifreq ifr{};
    fillName(ifr, m_name);
    ifr.ifr_data = reinterpret_cast<caddr_t>(&request);
    if (::ioctl(fd.get(), SIOCSVH, &ifr) < 0) {
        return fail(errnoError("SIOCSVH " + m_name + " vhid "
            + std::to_string(vhid.vhid)).message, errno);
    }
    return {};
}

Result<PfsyncConfig> Interface::pfsyncConfig() const
{
    auto fd = controlSocket(AF_INET);
    if (!fd) {
        return fail(errnoError("socket").message, errno);
    }
    pfsyncreq request{};
    ifreq ifr{};
    fillName(ifr, m_name);
    ifr.ifr_data = reinterpret_cast<caddr_t>(&request);
    if (::ioctl(fd.get(), SIOCGETPFSYNC, &ifr) < 0) {
        return fail(errnoError("SIOCGETPFSYNC " + m_name).message, errno);
    }
    PfsyncConfig config;
    config.syncDevice = request.pfsyncr_syncdev;
    if (request.pfsyncr_syncpeer.s_addr != 0) {
        Address peer;
        peer.family = AF_INET;
        peer.prefixLength = 32;
        std::memcpy(peer.bytes.data(), &request.pfsyncr_syncpeer, 4);
        config.syncPeer = peer;
    }
    config.maxUpdates = request.pfsyncr_maxupdates;
    config.defer = (request.pfsyncr_defer & PFSYNCF_DEFER) != 0;
    config.syncOk = (request.pfsyncr_defer & PFSYNCF_OK) != 0;
    return config;
}

Result<> Interface::setPfsyncConfig(const PfsyncConfig& config)
{
    // Read-modify-write: SIOCSETPFSYNC takes the whole pfsyncreq, and
    // a zero syncpeer resets to the multicast group.
    auto fd = controlSocket(AF_INET);
    if (!fd) {
        return fail(errnoError("socket").message, errno);
    }
    pfsyncreq request{};
    ::strlcpy(request.pfsyncr_syncdev, config.syncDevice.c_str(), IFNAMSIZ);
    if (config.syncPeer) {
        if (config.syncPeer->family != AF_INET) {
            return fail("pfsync IPv6 syncpeer needs SIOCSETPFSYNCNV "
                "(libnv), not supported yet");
        }
        std::memcpy(&request.pfsyncr_syncpeer, config.syncPeer->bytes.data(), 4);
    }
    request.pfsyncr_maxupdates = config.maxUpdates;
    request.pfsyncr_defer = config.defer ? PFSYNCF_DEFER : 0;
    ifreq ifr{};
    fillName(ifr, m_name);
    ifr.ifr_data = reinterpret_cast<caddr_t>(&request);
    if (::ioctl(fd.get(), SIOCSETPFSYNC, &ifr) < 0) {
        return fail(errnoError("SIOCSETPFSYNC " + m_name).message, errno);
    }
    return {};
}

} // namespace stelleri::kernel

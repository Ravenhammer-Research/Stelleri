#include "kernel/Interface.hpp"

#include "kernel/UniqueFd.hpp"

#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <net/if_dl.h>
#include <net/if_media.h>
#include <netinet/in.h>
#include <netinet6/in6_var.h>
#include <net/if_bridgevar.h>
#include <net/if_lagg.h>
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

Result<std::uint32_t> composeMedia(std::uint32_t current,
    const std::optional<std::string>& subtype,
    const std::vector<std::string>& options)
{
    std::uint32_t media = current;
    if (subtype) {
        auto parsed = parseMediaSubtype(*subtype);
        if (!parsed) {
            return fail("unknown media type '" + *subtype + "'");
        }
        media = (media & IFM_NMASK) | *parsed;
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
        broadcast->sin_addr.s_addr = sin->sin_addr.s_addr | ~mask->sin_addr.s_addr;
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
        ifra6.ifra_lifetime.ia6t_vltime = kInfiniteLifetime;
        ifra6.ifra_lifetime.ia6t_pltime = kInfiniteLifetime;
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

Result<> Interface::create(const std::string& name)
{
    auto fd = controlSocket(AF_INET);
    if (!fd) {
        return fail(errnoError("socket").message, errno);
    }
    ifreq ifr{};
    fillName(ifr, name);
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

Result<> Interface::setVlan(const std::string& parent, std::uint16_t tag)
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
            state.counters.inPackets = data->ifi_ipackets;
            state.counters.outPackets = data->ifi_opackets;
            state.counters.inMulticast = data->ifi_imcasts;
            state.counters.outMulticast = data->ifi_omcasts;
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
            + "' (failover, fec, lacp, loadbalance, roundrobin, broadcast, none)");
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
    case IFT_GIF: return "tunnel";
    case IFT_TUNNEL: return "tunnel";
    case IFT_WIREGUARD: return "tunnel";
    case IFT_PROPVIRTUAL: return "propVirtual";
    case IFT_INFINIBAND: return "infiniband";
    case IFT_STF: return "tunnel";
    default: return "other";
    }
}

std::optional<std::string> cloneDriverForIanaType(const std::string& identity)
{
    if (identity == "l2vlan") return "vlan";
    if (identity == "bridge" || identity == "ieee8021dBridge") return "bridge";
    if (identity == "ieee8023adLag") return "lagg";
    if (identity == "softwareLoopback") return "lo";
    if (identity == "epair") return "epair";
    if (identity == "tap") return "tap";
    if (identity == "tun") return "tun";
    if (identity == "gif") return "gif";
    // ethernetCsmacd/ieee80211 are physical; tunnel/other/propVirtual do
    // not name one driver. The caller must require clone-type for those.
    return std::nullopt;
}

std::optional<std::string> ianaTypeForCloneDriver(const std::string& driver)
{
    if (driver == "vlan") return "l2vlan";
    if (driver == "bridge") return "bridge";
    if (driver == "lagg") return "ieee8023adLag";
    if (driver == "lo") return "softwareLoopback";
    if (driver == "epair" || driver == "tap" || driver == "tun" || driver == "gif") {
        return driver; // stelleri-if-type identity
    }
    if (driver == "gre" || driver == "vxlan" || driver == "wg" || driver == "stf"
        || driver == "ovpn" || driver == "me") {
        return "tunnel";
    }
    if (driver == "carp" || driver == "disc" || driver == "enc" || driver == "pflog"
        || driver == "pfsync" || driver == "faith" || driver == "ppp" || driver == "sppp") {
        return "other";
    }
    return std::nullopt;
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

} // namespace stelleri::kernel

#include "kernel/Interface.hpp"

#include "kernel/UniqueFd.hpp"

#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <net/if_dl.h>
#include <net/if_media.h>
#include <netinet/in.h>
#include <netinet6/in6_var.h>
#include <net/if_vlan_var.h>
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
    {"rxcsum6", IFCAP_RXCSUM_IPV6},
    {"txcsum6", IFCAP_TXCSUM_IPV6},
    {"tso4", IFCAP_TSO4},
    {"tso6", IFCAP_TSO6},
    {"tso", IFCAP_TSO},
    {"lro", IFCAP_LRO},
    {"toe", IFCAP_TOE},
    {"wol", IFCAP_WOL},
    {"wol_ucast", IFCAP_WOL_UCAST},
    {"wol_mcast", IFCAP_WOL_MCAST},
    {"wol_magic", IFCAP_WOL_MAGIC},
    {"polling", IFCAP_POLLING},
    {"netcons", IFCAP_NETCONS},
    {"txrtlmt", IFCAP_TXRTLMT},
    {"hwrxtstmp", IFCAP_HWRXTSTMP},
    {"mextpg", IFCAP_MEXTPG},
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
            return fail("unknown capability '" + name + "'");
        }
        if ((*bit & supported) == 0) {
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
    for (const auto& entry : kCapabilityNames) {
        if ((capabilities & entry.bit) == entry.bit) {
            result.emplace_back(entry.name);
        }
    }
    return result;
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
    enabled &= ifr.ifr_reqcap;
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
            }
        }
    }
    ::freeifaddrs(ifap);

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

} // namespace stelleri::kernel

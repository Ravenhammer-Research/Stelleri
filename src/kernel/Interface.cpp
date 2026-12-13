#include "kernel/Interface.hpp"

#include "kernel/UniqueFd.hpp"

#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <net/if_dl.h>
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
#include <map>
#include <sstream>

namespace netrepo::kernel {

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
            if (addr.family != 0 && !(addr.family == AF_INET6 && IN6_IS_ADDR_LINKLOCAL(reinterpret_cast<in6_addr*>(addr.bytes.data())))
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

} // namespace netrepo::kernel

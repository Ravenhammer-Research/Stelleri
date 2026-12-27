#include "kernel/Route.hpp"

#include <sys/socket.h>
#include <net/if.h>
#include <net/if_dl.h>
#include <net/route.h>
#include <sys/sysctl.h>
#include <netinet/in.h>

#include <array>
#include <bit>
#include <fcntl.h>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <stdexcept>
#include <unistd.h>

namespace stelleri::kernel {

namespace {

/// All FIB switches in the process go through this lock. FreeBSD stores the
/// FIB in struct proc, so a temporary setfib() races with any other socket
/// creation.
std::mutex g_fibMutex;

class FibScope {
public:
    explicit FibScope(int fib)
        : m_lock(g_fibMutex)
    {
        m_previous = ::setfib(fib);
        if (m_previous < 0) {
            throw std::runtime_error(std::string("setfib: ") + std::strerror(errno));
        }
    }

    ~FibScope()
    {
        if (m_previous >= 0) {
            [[maybe_unused]] const auto restored = ::setfib(m_previous);
        }
    }

    FibScope(const FibScope&) = delete;
    FibScope& operator=(const FibScope&) = delete;

private:
    std::unique_lock<std::mutex> m_lock;
    int m_previous = -1;
};

constexpr std::size_t roundup(std::size_t len)
{
    return len > 0 ? (1 + ((len - 1) | (sizeof(long) - 1))) : sizeof(long);
}

in_addr mask4(std::uint8_t prefix)
{
    in_addr mask{};
    auto* bytes = reinterpret_cast<std::uint8_t*>(&mask);
    for (std::uint8_t i = 0; i < prefix && i < 32; ++i) {
        bytes[i / 8] |= static_cast<std::uint8_t>(0x80u >> (i % 8));
    }
    return mask;
}

in6_addr mask6(std::uint8_t prefix)
{
    in6_addr mask{};
    for (std::uint8_t i = 0; i < prefix && i < 128; ++i) {
        mask.s6_addr[i / 8] |= static_cast<std::uint8_t>(0x80u >> (i % 8));
    }
    return mask;
}

class Message {
public:
    Message()
    {
        std::memset(m_buffer.data(), 0, m_buffer.size());
    }

    rt_msghdr* header() { return reinterpret_cast<rt_msghdr*>(m_buffer.data()); }

    void append(const sockaddr* sa)
    {
        const auto len = roundup(sa->sa_len);
        if (m_offset + len > m_buffer.size()) {
            throw std::runtime_error("routing message too large");
        }
        std::memcpy(m_buffer.data() + m_offset, sa, sa->sa_len);
        m_offset += len;
    }

    void finalize()
    {
        header()->rtm_msglen = static_cast<u_short>(m_offset);
    }

    const char* data() const { return m_buffer.data(); }
    std::size_t size() const { return m_offset; }

private:
    std::array<char, 1024> m_buffer{};
    std::size_t m_offset = sizeof(rt_msghdr);
};

void appendSockaddr(Message& message, const Address& address, bool prefixAsMask,
    const std::string& interface = {})
{
    if (address.family == AF_INET) {
        sockaddr_in sin{};
        sin.sin_len = sizeof(sin);
        sin.sin_family = AF_INET;
        std::memcpy(&sin.sin_addr, address.bytes.data(), 4);
        if (prefixAsMask) {
            sin.sin_addr = mask4(address.prefixLength);
        }
        message.append(reinterpret_cast<const sockaddr*>(&sin));
    } else if (address.family == AF_INET6) {
        sockaddr_in6 sin6{};
        sin6.sin6_len = sizeof(sin6);
        sin6.sin6_family = AF_INET6;
        std::memcpy(&sin6.sin6_addr, address.bytes.data(), 16);
        if (prefixAsMask) {
            sin6.sin6_addr = mask6(address.prefixLength);
        } else if (IN6_IS_ADDR_LINKLOCAL(&sin6.sin6_addr) && !interface.empty()) {
            sin6.sin6_scope_id = ::if_nametoindex(interface.c_str());
        }
        message.append(reinterpret_cast<const sockaddr*>(&sin6));
    } else {
        throw std::runtime_error("unsupported address family");
    }
}


struct ParsedMessage {
    int family = AF_UNSPEC;
    std::optional<Address> destination;
    std::optional<Address> gateway;
    std::optional<std::array<std::uint8_t, 6>> linkAddress;
    std::string interface;
    std::uint8_t prefixLength = 0;
    bool haveMask = false;
    int flags = 0;
};

ParsedMessage parseMessage(const rt_msghdr& header)
{
    ParsedMessage parsed;
    parsed.flags = header.rtm_flags;

    const char* cursor = reinterpret_cast<const char*>(&header + 1);
    for (int bit = 1; bit && bit <= RTA_AUTHOR; bit <<= 1) {
        if (!(header.rtm_addrs & bit)) {
            continue;
        }
        const auto* sa = reinterpret_cast<const sockaddr*>(cursor);
        if (sa->sa_len == 0) {
            break;
        }

        if (bit == RTA_DST || bit == RTA_IFA) {
            if (sa->sa_family == AF_INET && !parsed.destination) {
                Address address;
                address.family = AF_INET;
                std::memcpy(address.bytes.data(), &reinterpret_cast<const sockaddr_in*>(sa)->sin_addr, 4);
                parsed.family = AF_INET;
                parsed.destination = address;
            } else if (sa->sa_family == AF_INET6 && !parsed.destination) {
                Address address;
                address.family = AF_INET6;
                std::memcpy(address.bytes.data(), &reinterpret_cast<const sockaddr_in6*>(sa)->sin6_addr, 16);
                parsed.family = AF_INET6;
                parsed.destination = address;
            }
        } else if (bit == RTA_GATEWAY) {
            if (sa->sa_family == AF_INET) {
                Address gateway;
                gateway.family = AF_INET;
                gateway.prefixLength = 32;
                std::memcpy(gateway.bytes.data(), &reinterpret_cast<const sockaddr_in*>(sa)->sin_addr, 4);
                parsed.gateway = gateway;
            } else if (sa->sa_family == AF_INET6) {
                Address gateway;
                gateway.family = AF_INET6;
                gateway.prefixLength = 128;
                std::memcpy(gateway.bytes.data(), &reinterpret_cast<const sockaddr_in6*>(sa)->sin6_addr, 16);
                parsed.gateway = gateway;
            } else if (sa->sa_family == AF_LINK) {
                const auto* sdl = reinterpret_cast<const sockaddr_dl*>(sa);
                if (parsed.interface.empty()) {
                    parsed.interface.assign(sdl->sdl_data, sdl->sdl_nlen);
                }
                if (sdl->sdl_alen == 6) {
                    std::array<std::uint8_t, 6> mac{};
                    std::memcpy(mac.data(), LLADDR(sdl), mac.size());
                    parsed.linkAddress = mac;
                }
            }
        } else if (bit == RTA_NETMASK) {
            parsed.haveMask = true;
            if (sa->sa_family == AF_INET) {
                parsed.prefixLength = static_cast<std::uint8_t>(
                    std::popcount(reinterpret_cast<const sockaddr_in*>(sa)->sin_addr.s_addr));
            } else if (sa->sa_family == AF_INET6) {
                const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(sa);
                for (int i = 0; i < 16; ++i) {
                    parsed.prefixLength += static_cast<std::uint8_t>(std::popcount(sin6->sin6_addr.s6_addr[i]));
                }
            }
        } else if (bit == RTA_IFP && parsed.interface.empty()) {
            if (sa->sa_family == AF_LINK) {
                const auto* sdl = reinterpret_cast<const sockaddr_dl*>(sa);
                parsed.interface.assign(sdl->sdl_data, sdl->sdl_nlen);
            }
        }

        cursor += roundup(sa->sa_len);
    }

    if (parsed.interface.empty() && header.rtm_index != 0) {
        char name[IFNAMSIZ] = {};
        if (::if_indextoname(header.rtm_index, name)) {
            parsed.interface = name;
        }
    }
    if (parsed.destination) {
        if (parsed.haveMask) {
            parsed.destination->prefixLength = parsed.prefixLength;
        } else if (header.rtm_flags & RTF_HOST) {
            parsed.destination->prefixLength = parsed.family == AF_INET ? 32 : 128;
        } else {
            parsed.destination->prefixLength = 0;
        }
    }
    return parsed;
}

} // namespace

Result<RouteSocket> RouteSocket::open(int fib)
{
    UniqueFd fd;
    try {
        FibScope scope(fib);
        fd = UniqueFd(::socket(AF_ROUTE, SOCK_RAW, 0));
    } catch (const std::exception& e) {
        return fail(e.what());
    }
    if (!fd) {
        return fail(std::string("AF_ROUTE socket: ") + std::strerror(errno), errno);
    }
    return RouteSocket(std::move(fd), fib);
}

Result<> RouteSocket::send(int type, const Route& route)
{
    try {
        Message message;
        auto* hdr = message.header();
        hdr->rtm_version = RTM_VERSION;
        hdr->rtm_type = static_cast<u_char>(type);
        hdr->rtm_flags = RTF_UP | RTF_STATIC;
        hdr->rtm_addrs = RTA_DST | RTA_NETMASK;
        if (route.gateway) {
            hdr->rtm_flags |= RTF_GATEWAY;
            hdr->rtm_addrs |= RTA_GATEWAY;
        }
        if (route.blackhole) {
            hdr->rtm_flags |= RTF_BLACKHOLE;
        }
        if (route.reject) {
            hdr->rtm_flags |= RTF_REJECT;
        }
        if (!route.interface.empty()) {
            hdr->rtm_index = ::if_nametoindex(route.interface.c_str());
            if (hdr->rtm_index == 0) {
                return fail("unknown interface " + route.interface);
            }
        }
        hdr->rtm_seq = ++m_seq;
        hdr->rtm_pid = ::getpid();

        appendSockaddr(message, route.destination, false);
        if (route.gateway) {
            appendSockaddr(message, *route.gateway, false, route.interface);
        }
        appendSockaddr(message, route.destination, true);
        message.finalize();

        return exchange(message.data(), message.size(), m_seq);
    } catch (const std::exception& e) {
        return fail(std::string("route message: ") + e.what());
    }
}

Result<> RouteSocket::exchange(const char* data, std::size_t size, int sequence)
{
    if (::write(m_fd.get(), data, size) < 0) {
        return fail(std::string("route write: ") + std::strerror(errno), errno);
    }

    for (;;) {
        std::array<char, 1024> reply{};
        const auto len = ::read(m_fd.get(), reply.data(), reply.size());
        if (len < 0) {
            if (errno == EINTR) {
                continue;
            }
            return fail(std::string("route read: ") + std::strerror(errno), errno);
        }
        if (len < static_cast<ssize_t>(sizeof(rt_msghdr))) {
            continue;
        }
        const auto* replyHeader = reinterpret_cast<const rt_msghdr*>(reply.data());
        if (replyHeader->rtm_seq != sequence) {
            continue;
        }
        if (replyHeader->rtm_errno) {
            return fail(std::string("route operation: ") + std::strerror(replyHeader->rtm_errno),
                replyHeader->rtm_errno);
        }
        return {};
    }
}

Result<std::vector<RouteEntry>> RouteSocket::list(int fib)
{
    int mib[7] = {CTL_NET, PF_ROUTE, 0, AF_UNSPEC, NET_RT_DUMP, 0, fib};
    std::size_t needed = 0;
    if (::sysctl(mib, 7, nullptr, &needed, nullptr, 0) < 0) {
        return fail(std::string("route sysctl estimate: ") + std::strerror(errno), errno);
    }
    if (needed == 0) {
        return std::vector<RouteEntry>{};
    }

    std::vector<char> buffer(needed);
    if (::sysctl(mib, 7, buffer.data(), &needed, nullptr, 0) < 0) {
        return fail(std::string("route sysctl dump: ") + std::strerror(errno), errno);
    }

    std::vector<RouteEntry> result;
    const char* limit = buffer.data() + needed;
    for (const char* next = buffer.data(); next < limit;) {
        const auto* header = reinterpret_cast<const rt_msghdr*>(next);
        if (header->rtm_msglen == 0 || next + header->rtm_msglen > limit) {
            break;
        }
        next += header->rtm_msglen;
        if (header->rtm_type != RTM_GET) {
            continue;
        }
        if ((header->rtm_flags & RTF_LLINFO) || !(header->rtm_flags & RTF_UP)) {
            continue;
        }

        auto parsed = parseMessage(*header);
        if (!parsed.destination) {
            continue;
        }
        RouteEntry entry;
        entry.fib = fib;
        entry.family = parsed.family;
        entry.destination = *parsed.destination;
        entry.gateway = std::move(parsed.gateway);
        entry.interface = std::move(parsed.interface);
        entry.flags = parsed.flags;
        result.push_back(std::move(entry));
    }
    return result;
}

Result<> RouteSocket::add(const Route& route)
{
    return send(RTM_ADD, route);
}

Result<> RouteSocket::remove(const Route& route)
{
    return send(RTM_DELETE, route);
}

Result<RouteMonitor> RouteMonitor::open(int fib)
{
    UniqueFd fd;
    try {
        FibScope scope(fib);
        fd = UniqueFd(::socket(AF_ROUTE, SOCK_RAW, 0));
    } catch (const std::exception& e) {
        return fail(e.what());
    }
    if (!fd) {
        return fail(std::string("route monitor socket: ") + std::strerror(errno), errno);
    }
    const int flags = ::fcntl(fd.get(), F_GETFL, 0);
    if (flags < 0 || ::fcntl(fd.get(), F_SETFL, flags | O_NONBLOCK) < 0) {
        return fail(std::string("route monitor nonblocking: ") + std::strerror(errno), errno);
    }
    return RouteMonitor(std::move(fd), fib);
}

Result<std::vector<RouteEvent>> RouteMonitor::drain()
{
    std::vector<RouteEvent> events;
    std::array<char, 8192> buffer{};
    for (;;) {
        const auto length = ::read(m_fd.get(), buffer.data(), buffer.size());
        if (length < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                break;
            }
            if (errno == EINTR) {
                continue;
            }
            return fail(std::string("route monitor read: ") + std::strerror(errno), errno);
        }
        if (length == 0) {
            break;
        }

        for (const char* next = buffer.data(); next < buffer.data() + length;) {
            if (static_cast<std::size_t>(buffer.data() + length - next) < sizeof(rt_msghdr)) {
                break;
            }
            const auto* header = reinterpret_cast<const rt_msghdr*>(next);
            if (header->rtm_msglen < sizeof(rt_msghdr) || next + header->rtm_msglen > buffer.data() + length) {
                break;
            }
            next += header->rtm_msglen;

            RouteEvent event;
            event.fib = m_fib;
            switch (header->rtm_type) {
            case RTM_ADD:
                event.type = RouteEventType::Added;
                break;
            case RTM_DELETE:
                event.type = RouteEventType::Deleted;
                break;
            case RTM_CHANGE:
                event.type = RouteEventType::Changed;
                break;
            case RTM_NEWADDR:
                event.type = RouteEventType::AddressAdded;
                break;
            case RTM_DELADDR:
                event.type = RouteEventType::AddressRemoved;
                break;
            case RTM_IFINFO:
                event.type = RouteEventType::InterfaceInfo;
                break;
            default:
                continue;
            }

            auto parsed = parseMessage(*header);
            event.family = parsed.family;
            event.destination = std::move(parsed.destination);
            event.gateway = std::move(parsed.gateway);
            event.interface = std::move(parsed.interface);
            event.flags = parsed.flags;
            events.push_back(std::move(event));
        }
    }
    return events;
}


namespace {

const char* algoSysctl(int family, bool list)
{
    if (family == AF_INET) {
        return list ? "net.route.algo.inet.algo_list"
                    : "net.route.algo.inet.algo";
    }
    if (family == AF_INET6) {
        return list ? "net.route.algo.inet6.algo_list"
                    : "net.route.algo.inet6.algo";
    }
    return nullptr;
}

Result<std::string> readSysctlString(const char* name)
{
    std::size_t needed = 0;
    if (::sysctlbyname(name, nullptr, &needed, nullptr, 0) < 0) {
        return fail(std::string("sysctl ") + name + ": "
                + std::strerror(errno),
            errno);
    }
    std::string value(needed, '\0');
    if (::sysctlbyname(name, value.data(), &needed, nullptr, 0) < 0) {
        return fail(std::string("sysctl ") + name + ": "
                + std::strerror(errno),
            errno);
    }
    value.resize(needed);
    while (!value.empty() && value.back() == '\0') {
        value.pop_back();
    }
    return value;
}

} // namespace

std::vector<std::string> parseFibAlgoList(const std::string& text)
{
    std::vector<std::string> names;
    std::size_t pos = 0;
    while (pos < text.size()) {
        const auto comma = text.find(',', pos);
        const auto end = comma == std::string::npos ? text.size() : comma;
        std::size_t begin = pos;
        std::size_t finish = end;
        while (begin < finish && text[begin] == ' ') {
            ++begin;
        }
        while (finish > begin && text[finish - 1] == ' ') {
            --finish;
        }
        if (finish > begin) {
            names.push_back(text.substr(begin, finish - begin));
        }
        if (comma == std::string::npos) {
            break;
        }
        pos = comma + 1;
    }
    return names;
}

Result<FibLookupAlgorithm> fibLookupAlgorithm(int fib, int family)
{
    const char* currentName = algoSysctl(family, false);
    const char* listName = algoSysctl(family, true);
    if (currentName == nullptr) {
        return fail("unsupported address family for FIB lookup algorithm");
    }
    try {
        // The handler picks the table from curthread->td_proc->p_fibnum;
        // both reads must happen inside this scope.
        FibScope scope(fib);
        auto current = readSysctlString(currentName);
        if (!current) {
            return std::unexpected(current.error());
        }
        auto list = readSysctlString(listName);
        if (!list) {
            return std::unexpected(list.error());
        }
        FibLookupAlgorithm result;
        result.fib = fib;
        result.family = family;
        result.current = *current;
        result.available = parseFibAlgoList(*list);
        return result;
    } catch (const std::exception& e) {
        return fail(e.what());
    }
}

Result<> setFibLookupAlgorithm(int fib, int family, const std::string& name)
{
    const char* sysctlName = algoSysctl(family, false);
    if (sysctlName == nullptr) {
        return fail("unsupported address family for FIB lookup algorithm");
    }
    // The kernel copies into char[32]; a longer name cannot be an
    // algorithm it knows.
    if (name.empty() || name.size() >= 32) {
        return fail("invalid FIB lookup algorithm name '" + name + "'");
    }
    try {
        FibScope scope(fib);
        if (::sysctlbyname(sysctlName, nullptr, nullptr, name.c_str(),
                name.size() + 1)
            < 0) {
            return fail(std::string("sysctl ") + sysctlName + "=" + name
                    + ": " + std::strerror(errno),
                errno);
        }
        auto actual = readSysctlString(sysctlName);
        if (!actual) {
            return std::unexpected(actual.error());
        }
        if (*actual != name) {
            return fail(std::string("sysctl ") + sysctlName + " is '"
                + *actual + "' after setting it to '" + name + "'");
        }
        return {};
    } catch (const std::exception& e) {
        return fail(e.what());
    }
}

Result<bool> routeMultipath()
{
    unsigned int value = 0;
    std::size_t length = sizeof(value);
    if (::sysctlbyname("net.route.multipath", &value, &length, nullptr, 0)
        < 0) {
        return fail(std::string("sysctl net.route.multipath: ")
                + std::strerror(errno),
            errno);
    }
    if (length != sizeof(value)) {
        return fail("sysctl net.route.multipath returned an unexpected size");
    }
    return value != 0;
}

Result<> setRouteMultipath(bool enabled)
{
    unsigned int value = enabled ? 1 : 0;
    if (::sysctlbyname("net.route.multipath", nullptr, nullptr, &value,
            sizeof(value))
        < 0) {
        return fail(std::string("sysctl net.route.multipath: ")
                + std::strerror(errno),
            errno);
    }
    auto actual = routeMultipath();
    if (!actual) {
        return std::unexpected(actual.error());
    }
    if (*actual != enabled) {
        return fail(std::string("net.route.multipath is ")
            + (*actual ? "1" : "0") + " after setting it to "
            + (enabled ? "1" : "0"));
    }
    return {};
}

} // namespace stelleri::kernel

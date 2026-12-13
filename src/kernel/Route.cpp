#include "kernel/Route.hpp"

#include <net/if.h>
#include <net/if_dl.h>
#include <net/route.h>
#include <sys/sysctl.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include <array>
#include <bit>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <stdexcept>
#include <unistd.h>

namespace netrepo::kernel {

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
            (void)::setfib(m_previous);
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

void appendSockaddr(Message& message, const Address& address, bool prefixAsMask)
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
        }
        message.append(reinterpret_cast<const sockaddr*>(&sin6));
    } else {
        throw std::runtime_error("unsupported address family");
    }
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
            appendSockaddr(message, *route.gateway, false);
        }
        appendSockaddr(message, route.destination, true);
        message.finalize();

        if (::write(m_fd.get(), message.data(), message.size()) < 0) {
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
            if (replyHeader->rtm_seq != m_seq) {
                continue;
            }
            if (replyHeader->rtm_errno) {
                return fail(std::string("route operation: ") + std::strerror(replyHeader->rtm_errno),
                    replyHeader->rtm_errno);
            }
            return {};
        }
    } catch (const std::exception& e) {
        return fail(std::string("route message: ") + e.what());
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

        RouteEntry entry;
        entry.fib = fib;
        entry.flags = header->rtm_flags;
        bool haveDestination = false;
        bool haveMask = false;
        std::uint8_t maskBits = 0;

        const char* cursor = reinterpret_cast<const char*>(header + 1);
        for (int bit = 1; bit && bit <= RTA_AUTHOR; bit <<= 1) {
            if (!(header->rtm_addrs & bit)) {
                continue;
            }
            const auto* sa = reinterpret_cast<const sockaddr*>(cursor);
            if (sa->sa_len == 0) {
                break;
            }

            if (bit == RTA_DST) {
                if (sa->sa_family == AF_INET) {
                    entry.family = AF_INET;
                    entry.destination.family = AF_INET;
                    std::memcpy(entry.destination.bytes.data(),
                        &reinterpret_cast<const sockaddr_in*>(sa)->sin_addr, 4);
                    haveDestination = true;
                } else if (sa->sa_family == AF_INET6) {
                    entry.family = AF_INET6;
                    entry.destination.family = AF_INET6;
                    std::memcpy(entry.destination.bytes.data(),
                        &reinterpret_cast<const sockaddr_in6*>(sa)->sin6_addr, 16);
                    haveDestination = true;
                }
            } else if (bit == RTA_GATEWAY) {
                if (sa->sa_family == AF_INET) {
                    Address gateway;
                    gateway.family = AF_INET;
                    gateway.prefixLength = 32;
                    std::memcpy(gateway.bytes.data(),
                        &reinterpret_cast<const sockaddr_in*>(sa)->sin_addr, 4);
                    entry.gateway = gateway;
                } else if (sa->sa_family == AF_INET6) {
                    Address gateway;
                    gateway.family = AF_INET6;
                    gateway.prefixLength = 128;
                    std::memcpy(gateway.bytes.data(),
                        &reinterpret_cast<const sockaddr_in6*>(sa)->sin6_addr, 16);
                    entry.gateway = gateway;
                } else if (sa->sa_family == AF_LINK && entry.interface.empty()) {
                    const auto* sdl = reinterpret_cast<const sockaddr_dl*>(sa);
                    entry.interface.assign(sdl->sdl_data, sdl->sdl_nlen);
                }
            } else if (bit == RTA_NETMASK) {
                haveMask = true;
                if (sa->sa_family == AF_INET) {
                    const auto* sin = reinterpret_cast<const sockaddr_in*>(sa);
                    maskBits = static_cast<std::uint8_t>(std::popcount(sin->sin_addr.s_addr));
                } else if (sa->sa_family == AF_INET6) {
                    const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(sa);
                    for (int i = 0; i < 16; ++i) {
                        maskBits += static_cast<std::uint8_t>(std::popcount(sin6->sin6_addr.s6_addr[i]));
                    }
                }
            } else if (bit == RTA_IFP && entry.interface.empty()) {
                if (sa->sa_family == AF_LINK) {
                    const auto* sdl = reinterpret_cast<const sockaddr_dl*>(sa);
                    entry.interface.assign(sdl->sdl_data, sdl->sdl_nlen);
                }
            }

            cursor += roundup(sa->sa_len);
        }

        if (!haveDestination) {
            continue;
        }
        if (haveMask) {
            entry.destination.prefixLength = maskBits;
        } else if (header->rtm_flags & RTF_HOST) {
            entry.destination.prefixLength = entry.family == AF_INET ? 32 : 128;
        } else {
            entry.destination.prefixLength = 0;
        }
        if (entry.interface.empty() && header->rtm_index != 0) {
            char name[IFNAMSIZ] = {};
            if (::if_indextoname(header->rtm_index, name)) {
                entry.interface = name;
            }
        }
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

} // namespace netrepo::kernel

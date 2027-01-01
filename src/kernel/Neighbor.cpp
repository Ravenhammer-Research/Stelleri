#include "kernel/Neighbor.hpp"

#include <net/if.h>
#include <netlink/netlink.h>
#include <netlink/route/common.h>
#include <netlink/route/neigh.h>
#include <sys/socket.h>

#include <cerrno>
#include <cstring>
#include <format>

namespace stelleri::kernel {

namespace {

std::string errnoText(const char* what)
{
    return std::format("{}: {}", what, std::strerror(errno));
}

std::uint8_t familyOf(const Address& ip)
{
    return ip.family == AF_INET ? AF_INET : AF_INET6;
}

std::size_t addressLength(const Address& ip)
{
    return ip.family == AF_INET ? 4 : 16;
}

struct AttributeIterator {
    nlattr* current = nullptr;
    int remaining = 0;

    bool valid() const
    {
        return current && remaining >= static_cast<int>(sizeof(nlattr))
            && current->nla_len >= sizeof(nlattr)
            && current->nla_len <= static_cast<std::uint16_t>(remaining);
    }

    void next()
    {
        const auto step = NLA_ALIGN(current->nla_len);
        remaining -= static_cast<int>(step);
        current = reinterpret_cast<nlattr*>(reinterpret_cast<std::uint8_t*>(current) + step);
    }

    std::uint16_t type() const { return current->nla_type & NLA_TYPE_MASK; }
    const void* data() const { return reinterpret_cast<const std::uint8_t*>(current) + NLA_HDRLEN; }
    std::size_t length() const { return current->nla_len - NLA_HDRLEN; }
};

} // namespace

Result<NeighborSocket> NeighborSocket::open()
{
    UniqueFd fd(::socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE));
    if (!fd) {
        return fail(errnoText("netlink socket"), errno);
    }
    sockaddr_nl local{};
    local.nl_family = AF_NETLINK;
    if (::bind(fd.get(), reinterpret_cast<sockaddr*>(&local), sizeof(local)) < 0) {
        return fail(errnoText("netlink bind"), errno);
    }
    return NeighborSocket(std::move(fd));
}

Result<> NeighborSocket::request(std::uint16_t type,
    std::uint16_t flags,
    const std::string& interface,
    const Address& ip,
    const std::optional<std::array<std::uint8_t, 6>>& mac)
{
    const unsigned index = ::if_nametoindex(interface.c_str());
    if (index == 0) {
        return fail(std::format("unknown interface {}", interface));
    }

    std::array<std::uint8_t, 256> buffer{};
    auto* header = reinterpret_cast<nlmsghdr*>(buffer.data());
    header->nlmsg_len = NLMSG_LENGTH(sizeof(ndmsg));
    header->nlmsg_type = type;
    header->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | flags;
    header->nlmsg_seq = ++m_seq;

    auto* neighbor = reinterpret_cast<ndmsg*>(NLMSG_DATA(header));
    neighbor->ndm_family = familyOf(ip);
    neighbor->ndm_ifindex = static_cast<std::int32_t>(index);
    neighbor->ndm_state = NUD_PERMANENT;

    auto addAttribute = [&](std::uint16_t attributeType, const void* data, std::size_t length) {
        auto* attribute = reinterpret_cast<nlattr*>(buffer.data() + header->nlmsg_len);
        attribute->nla_type = attributeType;
        attribute->nla_len = static_cast<std::uint16_t>(NLA_HDRLEN + length);
        std::memcpy(reinterpret_cast<std::uint8_t*>(attribute) + NLA_HDRLEN, data, length);
        header->nlmsg_len += NLA_ALIGN(attribute->nla_len);
    };
    addAttribute(NDA_DST, ip.bytes.data(), addressLength(ip));
    if (mac) {
        addAttribute(NDA_LLADDR, mac->data(), mac->size());
    }

    sockaddr_nl kernel{};
    kernel.nl_family = AF_NETLINK;
    if (::sendto(m_fd.get(), buffer.data(), header->nlmsg_len, 0,
            reinterpret_cast<sockaddr*>(&kernel), sizeof(kernel))
        < 0) {
        return fail(errnoText("netlink send"), errno);
    }

    std::array<std::uint8_t, 1024> reply{};
    const auto length = ::recv(m_fd.get(), reply.data(), reply.size(), 0);
    if (length < 0) {
        return fail(errnoText("netlink recv"), errno);
    }
    int remaining = static_cast<int>(length);
    for (auto* message = reinterpret_cast<nlmsghdr*>(reply.data()); NLMSG_OK(message, remaining);
        message = NLMSG_NEXT(message, remaining)) {
        if (message->nlmsg_type != NLMSG_ERROR) {
            continue;
        }
        const auto* error = reinterpret_cast<const nlmsgerr*>(NLMSG_DATA(message));
        if (error->error != 0) {
            return fail(std::string("netlink: ") + std::strerror(-error->error), -error->error);
        }
        return {};
    }
    return {};
}

Result<> NeighborSocket::add(
    const std::string& interface, const Address& ip, const std::array<std::uint8_t, 6>& mac)
{
    return request(RTM_NEWNEIGH, NLM_F_CREATE | NLM_F_REPLACE, interface, ip, mac);
}

Result<> NeighborSocket::remove(const std::string& interface, const Address& ip)
{
    return request(RTM_DELNEIGH, 0, interface, ip, std::nullopt);
}

Result<std::vector<NeighborEntry>> NeighborSocket::list()
{
    std::array<std::uint8_t, 128> buffer{};
    auto* header = reinterpret_cast<nlmsghdr*>(buffer.data());
    header->nlmsg_len = NLMSG_LENGTH(sizeof(ndmsg));
    header->nlmsg_type = RTM_GETNEIGH;
    header->nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    header->nlmsg_seq = ++m_seq;
    auto* neighbor = reinterpret_cast<ndmsg*>(NLMSG_DATA(header));
    neighbor->ndm_family = AF_UNSPEC;

    sockaddr_nl kernel{};
    kernel.nl_family = AF_NETLINK;
    if (::sendto(m_fd.get(), buffer.data(), header->nlmsg_len, 0,
            reinterpret_cast<sockaddr*>(&kernel), sizeof(kernel))
        < 0) {
        return fail(errnoText("netlink send"), errno);
    }

    std::vector<NeighborEntry> result;
    std::array<std::uint8_t, 8192> reply{};
    for (;;) {
        const auto length = ::recv(m_fd.get(), reply.data(), reply.size(), 0);
        if (length < 0) {
            if (errno == EINTR) {
                continue;
            }
            return fail(errnoText("netlink recv"), errno);
        }
        int remaining = static_cast<int>(length);
        for (auto* message = reinterpret_cast<nlmsghdr*>(reply.data());
            NLMSG_OK(message, remaining); message = NLMSG_NEXT(message, remaining)) {
            if (message->nlmsg_type == NLMSG_DONE) {
                return result;
            }
            if (message->nlmsg_type == NLMSG_ERROR) {
                const auto* error = reinterpret_cast<const nlmsgerr*>(NLMSG_DATA(message));
                if (error->error != 0) {
                    return fail(
                        std::string("netlink: ") + std::strerror(-error->error), -error->error);
                }
                continue;
            }
            if (message->nlmsg_type != RTM_NEWNEIGH) {
                continue;
            }

            const auto* entry = reinterpret_cast<const ndmsg*>(NLMSG_DATA(message));
            NeighborEntry parsed;
            bool haveIp = false;
            bool haveMac = false;

            auto* attributesStart = reinterpret_cast<std::uint8_t*>(const_cast<ndmsg*>(entry))
                + NLA_ALIGN(sizeof(ndmsg));
            const int attributesLength = static_cast<int>(message->nlmsg_len)
                - static_cast<int>(NLMSG_HDRLEN) - static_cast<int>(NLA_ALIGN(sizeof(ndmsg)));
            AttributeIterator attributes{
                .current = reinterpret_cast<nlattr*>(attributesStart),
                .remaining = attributesLength,
            };
            for (; attributes.valid(); attributes.next()) {
                if (attributes.type() == NDA_DST
                    && (attributes.length() == 4 || attributes.length() == 16)) {
                    parsed.ip.family = attributes.length() == 4 ? AF_INET : AF_INET6;
                    std::memcpy(parsed.ip.bytes.data(), attributes.data(), attributes.length());
                    haveIp = true;
                } else if (attributes.type() == NDA_LLADDR && attributes.length() == 6) {
                    std::memcpy(parsed.mac.data(), attributes.data(), parsed.mac.size());
                    haveMac = true;
                }
            }
            if (!haveIp) {
                continue;
            }
            // Dynamic cache entries without a link-layer address
            // (incomplete) are operational state too; keep them.
            parsed.hasMac = haveMac;
            parsed.state = entry->ndm_state;
            parsed.flags = entry->ndm_flags;
            parsed.isRouter = (entry->ndm_flags & NTF_ROUTER) != 0;
            parsed.permanent =
                (entry->ndm_flags & NTF_STICKY) != 0 || entry->ndm_state == NUD_PERMANENT;
            parsed.ip.prefixLength = parsed.ip.family == AF_INET ? 32 : 128;
            char name[IFNAMSIZ] = {};
            if (entry->ndm_ifindex > 0
                && ::if_indextoname(static_cast<unsigned>(entry->ndm_ifindex), name)) {
                parsed.interface = name;
            }
            result.push_back(std::move(parsed));
        }
    }
}

std::optional<std::string> neighborStateName(std::uint16_t nudState, bool hasMac)
{
    switch (nudState) {
    case NUD_INCOMPLETE: return "incomplete";
    case NUD_REACHABLE: return "reachable";
    case NUD_STALE: return "stale";
    case NUD_DELAY: return "delay";
    case NUD_PROBE: return "probe";
    case NUD_FAILED: return "incomplete";
    case NUD_PERMANENT: return "reachable";
    case NUD_NOARP: return "reachable";
    case NUD_NONE:
        return hasMac ? std::optional<std::string>("stale")
                      : std::optional<std::string>("incomplete");
    default: return std::nullopt;
    }
}

} // namespace stelleri::kernel

#include "kernel/Netgraph.hpp"

#include <sys/types.h>
#include <sys/socket.h>

#include <net/ethernet.h>
#include <net/bpf.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include <netgraph/ng_message.h>
#include <netgraph/ng_socket.h>
#include <netgraph/ng_ether.h>
#include <netgraph/ng_iface.h>
#include <netgraph/ng_bridge.h>
#include <netgraph/ng_vlan.h>
#include <netgraph/ng_pppoe.h>
#include <netgraph/ng_ksocket.h>
#include <netgraph/ng_bpf.h>
#include <netgraph/ng_one2many.h>
#include <netgraph/ng_tee.h>

#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <poll.h>
#include <unistd.h>

namespace stelleri::kernel {
namespace {

std::unexpected<Error> errnoFail(const std::string& what)
{
    const int code = errno;
    return fail(what + ": " + std::strerror(code), code);
}

bool validToken(const std::string& value)
{
    if (value.empty() || value.size() > 31)
        return false;
    for (const char c : value) {
        if (c == '.' || c == ':' || c == ' ' || c == '\t' || c == '\0')
            return false;
    }
    return true;
}

template <typename T>
std::vector<std::uint8_t> toBytes(const T& value)
{
    std::vector<std::uint8_t> bytes(sizeof(T));
    std::memcpy(bytes.data(), &value, sizeof(T));
    return bytes;
}

template <typename T>
Result<T> fromBytes(std::span<const std::uint8_t> payload, const char* what)
{
    if (payload.size() < sizeof(T))
        return fail(std::string("netgraph ") + what + " reply too short ("
            + std::to_string(payload.size()) + " bytes)");
    T value {};
    std::memcpy(&value, payload.data(), sizeof(T));
    return value;
}

std::string fixedString(const char* text, std::size_t size)
{
    std::size_t length = 0;
    while (length < size && text[length] != '\0')
        ++length;
    return std::string(text, length);
}

template <std::size_t Size>
void copyFixed(char (&dest)[Size], const std::string& value)
{
    std::memset(dest, 0, Size);
    std::memcpy(dest, value.data(), std::min(value.size(), Size - 1));
}

NetgraphNodeInfo nodeInfoOf(const struct nodeinfo& info)
{
    return { fixedString(info.name, sizeof(info.name)),
        fixedString(info.type, sizeof(info.type)),
        static_cast<std::uint32_t>(info.id), info.hooks };
}

std::vector<std::uint8_t> stringBytes(const std::string& value)
{
    return { value.begin(), value.end() };
}

std::vector<std::uint8_t> int32Bytes(std::int32_t value)
{
    return toBytes(value);
}

std::vector<std::uint8_t> uint32Bytes(std::uint32_t value)
{
    return toBytes(value);
}

Result<std::string> replyString(std::span<const std::uint8_t> payload,
    const char* what)
{
    if (payload.empty())
        return fail(std::string("netgraph ") + what + " reply empty");
    return fixedString(reinterpret_cast<const char*>(payload.data()),
        payload.size());
}

Result<std::uint32_t> replyUint32(std::span<const std::uint8_t> payload,
    const char* what)
{
    return fromBytes<std::uint32_t>(payload, what);
}

Result<bool> replyBool(std::span<const std::uint8_t> payload, const char* what)
{
    auto value = fromBytes<std::int32_t>(payload, what);
    if (!value)
        return std::unexpected(value.error());
    return *value != 0;
}

Result<> noReply(Result<std::vector<std::uint8_t>> result)
{
    if (!result)
        return std::unexpected(result.error());
    return {};
}

} // namespace

bool validNetgraphName(const std::string& name)
{
    return validToken(name);
}

bool validNetgraphHook(const std::string& hook)
{
    return validToken(hook);
}

bool validNetgraphType(const std::string& type)
{
    return validToken(type);
}

std::string netgraphNodePath(const std::string& name)
{
    return name + ":";
}

std::string netgraphIdPath(std::uint32_t id)
{
    return "[" + std::to_string(id) + "]:";
}

std::optional<std::string> netgraphCreationHook(const std::string& type)
{
    // One hook each type is known to accept on a fresh node; the
    // creating MKPEER connects through it and the plugin then
    // disconnects the temporary control-socket hook.
    if (type == "bridge")
        return "link0";
    if (type == "iface" || type == "eiface")
        return "inet";
    if (type == "vlan")
        return "downstream";
    if (type == "pppoe")
        return "ethernet";
    if (type == "tee")
        return "left";
    if (type == "one2many")
        return "one";
    if (type == "bpf" || type == "echo")
        return "hook";
    return std::nullopt;
}

bool netgraphCreatable(const std::string& type)
{
    // ether nodes are created by the kernel per Ethernet interface
    // (and the module does not autoload); a socket node belongs to
    // the process holding the PF_NETGRAPH socket.
    return type != "ether" && type != "socket";
}

std::vector<std::uint8_t> encodeNetgraphMkpeer(const std::string& type,
    const std::string& ourHook, const std::string& peerHook)
{
    struct ngm_mkpeer request {};
    copyFixed(request.type, type);
    copyFixed(request.ourhook, ourHook);
    copyFixed(request.peerhook, peerHook);
    return toBytes(request);
}

std::vector<std::uint8_t> encodeNetgraphConnect(const std::string& peerPath,
    const std::string& ourHook, const std::string& peerHook)
{
    struct ngm_connect request {};
    copyFixed(request.path, peerPath);
    copyFixed(request.ourhook, ourHook);
    copyFixed(request.peerhook, peerHook);
    return toBytes(request);
}

std::vector<std::uint8_t> encodeNetgraphRmhook(const std::string& hook)
{
    struct ngm_rmhook request {};
    copyFixed(request.ourhook, hook);
    return toBytes(request);
}

std::vector<std::uint8_t> encodeNetgraphName(const std::string& name)
{
    struct ngm_name request {};
    copyFixed(request.name, name);
    return toBytes(request);
}

Result<std::vector<NetgraphNodeInfo>> parseNetgraphNodeList(
    std::span<const std::uint8_t> payload)
{
    auto header = fromBytes<struct namelist>(payload, "node list");
    if (!header)
        return std::unexpected(header.error());
    const std::size_t count = header->numnames;
    const std::size_t needed = sizeof(std::uint32_t)
        + count * sizeof(struct nodeinfo);
    if (payload.size() < needed)
        return fail("netgraph node list reply truncated");
    std::vector<NetgraphNodeInfo> nodes;
    nodes.reserve(count);
    for (std::size_t i = 0; i < count; ++i) {
        struct nodeinfo info {};
        std::memcpy(&info,
            payload.data() + sizeof(std::uint32_t) + i * sizeof(info),
            sizeof(info));
        nodes.push_back(nodeInfoOf(info));
    }
    return nodes;
}

Result<NetgraphHookList> parseNetgraphHookList(
    std::span<const std::uint8_t> payload)
{
    auto header = fromBytes<struct nodeinfo>(payload, "hook list");
    if (!header)
        return std::unexpected(header.error());
    const std::size_t count = header->hooks;
    const std::size_t needed = sizeof(struct nodeinfo)
        + count * sizeof(struct linkinfo);
    if (payload.size() < needed)
        return fail("netgraph hook list reply truncated");
    NetgraphHookList result;
    result.node = nodeInfoOf(*header);
    result.hooks.reserve(count);
    for (std::size_t i = 0; i < count; ++i) {
        struct linkinfo link {};
        std::memcpy(&link,
            payload.data() + sizeof(struct nodeinfo) + i * sizeof(link),
            sizeof(link));
        result.hooks.push_back(
            { fixedString(link.ourhook, sizeof(link.ourhook)),
                fixedString(link.peerhook, sizeof(link.peerhook)),
                nodeInfoOf(link.nodeinfo) });
    }
    return result;
}

Result<std::vector<NetgraphTypeInfo>> parseNetgraphTypeList(
    std::span<const std::uint8_t> payload)
{
    auto count = fromBytes<std::uint32_t>(payload, "type list");
    if (!count)
        return std::unexpected(count.error());
    const std::size_t needed = sizeof(std::uint32_t)
        + *count * sizeof(struct typeinfo);
    if (payload.size() < needed)
        return fail("netgraph type list reply truncated");
    std::vector<NetgraphTypeInfo> types;
    types.reserve(*count);
    for (std::uint32_t i = 0; i < *count; ++i) {
        struct typeinfo info {};
        std::memcpy(&info,
            payload.data() + sizeof(std::uint32_t) + i * sizeof(info),
            sizeof(info));
        types.push_back(
            { fixedString(info.typename, sizeof(info.typename)), info.numhooks });
    }
    return types;
}

std::optional<std::array<std::uint8_t, 6>> parseMacAddress(const std::string& text)
{
    std::array<std::uint8_t, 6> address {};
    unsigned int octets[6] = {};
    char extra = '\0';
    if (std::sscanf(text.c_str(), "%2x:%2x:%2x:%2x:%2x:%2x%c", &octets[0],
            &octets[1], &octets[2], &octets[3], &octets[4], &octets[5], &extra)
        != 6)
        return std::nullopt;
    for (std::size_t i = 0; i < address.size(); ++i)
        address[i] = static_cast<std::uint8_t>(octets[i]);
    return address;
}

std::string formatMacAddress(const std::array<std::uint8_t, 6>& address)
{
    char text[18];
    std::snprintf(text, sizeof(text), "%02x:%02x:%02x:%02x:%02x:%02x",
        address[0], address[1], address[2], address[3], address[4],
        address[5]);
    return text;
}

Result<std::vector<std::uint8_t>> encodeNetgraphSockaddr(
    const NetgraphSocketAddress& address)
{
    struct in_addr v4 {};
    if (::inet_pton(AF_INET, address.address.c_str(), &v4) == 1) {
        struct sockaddr_in sin {};
        sin.sin_len = sizeof(sin);
        sin.sin_family = AF_INET;
        sin.sin_port = htons(address.port);
        sin.sin_addr = v4;
        return toBytes(sin);
    }
    struct in6_addr v6 {};
    if (::inet_pton(AF_INET6, address.address.c_str(), &v6) == 1) {
        struct sockaddr_in6 sin6 {};
        sin6.sin6_len = sizeof(sin6);
        sin6.sin6_family = AF_INET6;
        sin6.sin6_port = htons(address.port);
        sin6.sin6_addr = v6;
        return toBytes(sin6);
    }
    return fail("netgraph socket address is not a numeric IP address: "
        + address.address);
}

Result<NetgraphSocketAddress> decodeNetgraphSockaddr(
    std::span<const std::uint8_t> payload)
{
    if (payload.size() < sizeof(struct sockaddr))
        return fail("netgraph socket address reply too short");
    const auto* sa = reinterpret_cast<const struct sockaddr*>(payload.data());
    char text[INET6_ADDRSTRLEN] = {};
    if (sa->sa_family == AF_INET) {
        auto sin = fromBytes<struct sockaddr_in>(payload, "socket address");
        if (!sin)
            return std::unexpected(sin.error());
        if (::inet_ntop(AF_INET, &sin->sin_addr, text, sizeof(text)) == nullptr)
            return errnoFail("netgraph inet_ntop");
        return NetgraphSocketAddress { text, ntohs(sin->sin_port) };
    }
    if (sa->sa_family == AF_INET6) {
        auto sin6 = fromBytes<struct sockaddr_in6>(payload, "socket address");
        if (!sin6)
            return std::unexpected(sin6.error());
        if (::inet_ntop(AF_INET6, &sin6->sin6_addr, text, sizeof(text))
            == nullptr)
            return errnoFail("netgraph inet_ntop");
        return NetgraphSocketAddress { text, ntohs(sin6->sin6_port) };
    }
    return fail("netgraph socket address family "
        + std::to_string(sa->sa_family) + " is not IP");
}

Result<NetgraphSocket> NetgraphSocket::open()
{
    const int fd = ::socket(PF_NETGRAPH, SOCK_DGRAM | SOCK_CLOEXEC, NG_CONTROL);
    if (fd < 0)
        return errnoFail("netgraph control socket");
    return NetgraphSocket(UniqueFd(fd));
}

Result<std::vector<std::uint8_t>> NetgraphSocket::sendMessage(
    const std::string& path, std::uint32_t cookie, std::uint32_t command,
    std::span<const std::uint8_t> payload, bool expectReply)
{
    // sockaddr_ng sg_data is 32 bytes (NG_NODESIZ) on FreeBSD 16:
    // a 31-character node name plus ':' exactly fills it.
    if (path.size() > sizeof(struct sockaddr_ng {}.sg_data))
        return fail("netgraph path too long for sockaddr_ng: " + path);
    const std::uint32_t token = ++m_token;
    std::vector<std::uint8_t> message(sizeof(struct ng_mesg) + payload.size());
    auto* mesg = reinterpret_cast<struct ng_mesg*>(message.data());
    mesg->header.version = NG_VERSION;
    mesg->header.arglen = static_cast<std::uint32_t>(payload.size());
    mesg->header.cmd = command;
    mesg->header.flags = NGF_ORIG;
    mesg->header.token = token;
    mesg->header.typecookie = cookie;
    if (!payload.empty())
        std::memcpy(mesg->data, payload.data(), payload.size());

    struct sockaddr_ng address {};
    address.sg_len = sizeof(address);
    address.sg_family = AF_NETGRAPH;
    std::memcpy(address.sg_data, path.data(),
        std::min(path.size(), sizeof(address.sg_data)));
    if (::sendto(m_fd.get(), message.data(), message.size(), 0,
            reinterpret_cast<struct sockaddr*>(&address), sizeof(address))
        < 0)
        return errnoFail("netgraph message to " + path);
    if (!expectReply)
        return std::vector<std::uint8_t> {};

    const auto deadline = std::chrono::steady_clock::now()
        + std::chrono::milliseconds(m_timeoutMs);
    std::vector<std::uint8_t> buffer(256 * 1024);
    while (true) {
        const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
            deadline - std::chrono::steady_clock::now());
        if (remaining.count() <= 0)
            return fail("netgraph reply from " + path + " timed out");
        struct pollfd pfd { m_fd.get(), POLLIN, 0 };
        const int ready = ::poll(&pfd, 1, static_cast<int>(remaining.count()));
        if (ready < 0) {
            if (errno == EINTR)
                continue;
            return errnoFail("netgraph poll");
        }
        if (ready == 0)
            return fail("netgraph reply from " + path + " timed out");
        const ssize_t received = ::recv(m_fd.get(), buffer.data(), buffer.size(), 0);
        if (received < 0) {
            if (errno == EINTR)
                continue;
            return errnoFail("netgraph receive");
        }
        if (static_cast<std::size_t>(received) < sizeof(struct ng_mesg))
            continue;
        const auto* reply = reinterpret_cast<const struct ng_mesg*>(buffer.data());
        // Asynchronous messages (ng_pppoe success/fail/close, ...) and
        // late replies to abandoned tokens arrive on the same socket;
        // only the matching token is this exchange's reply.
        if (reply->header.token != token
            || (reply->header.flags & NGF_RESP) == 0)
            continue;
        const std::size_t arglen = reply->header.arglen;
        if (sizeof(struct ng_mesg) + arglen
            > static_cast<std::size_t>(received))
            return fail("netgraph reply from " + path + " truncated");
        return std::vector<std::uint8_t>(reply->data, reply->data + arglen);
    }
}

Result<std::vector<NetgraphNodeInfo>> NetgraphSocket::listNodes()
{
    auto reply = sendMessage(".:", NGM_GENERIC_COOKIE, NGM_LISTNODES, {}, true);
    if (!reply)
        return std::unexpected(reply.error());
    return parseNetgraphNodeList(*reply);
}

Result<std::vector<NetgraphTypeInfo>> NetgraphSocket::listTypes()
{
    auto reply = sendMessage(".:", NGM_GENERIC_COOKIE, NGM_LISTTYPES, {}, true);
    if (!reply)
        return std::unexpected(reply.error());
    return parseNetgraphTypeList(*reply);
}

Result<NetgraphNodeInfo> NetgraphSocket::nodeInfo(const std::string& path)
{
    auto reply = sendMessage(path, NGM_GENERIC_COOKIE, NGM_NODEINFO, {}, true);
    if (!reply)
        return std::unexpected(reply.error());
    auto info = fromBytes<struct nodeinfo>(*reply, "node info");
    if (!info)
        return std::unexpected(info.error());
    return nodeInfoOf(*info);
}

Result<NetgraphHookList> NetgraphSocket::listHooks(const std::string& path)
{
    auto reply = sendMessage(path, NGM_GENERIC_COOKIE, NGM_LISTHOOKS, {}, true);
    if (!reply)
        return std::unexpected(reply.error());
    return parseNetgraphHookList(*reply);
}

Result<> NetgraphSocket::mkpeer(const std::string& path, const std::string& type,
    const std::string& ourHook, const std::string& peerHook)
{
    return noReply(sendMessage(path, NGM_GENERIC_COOKIE, NGM_MKPEER,
        encodeNetgraphMkpeer(type, ourHook, peerHook), false));
}

Result<> NetgraphSocket::connect(const std::string& path,
    const std::string& peerPath, const std::string& ourHook,
    const std::string& peerHook)
{
    return noReply(sendMessage(path, NGM_GENERIC_COOKIE, NGM_CONNECT,
        encodeNetgraphConnect(peerPath, ourHook, peerHook), false));
}

Result<> NetgraphSocket::rmhook(const std::string& path, const std::string& hook)
{
    return noReply(sendMessage(path, NGM_GENERIC_COOKIE, NGM_RMHOOK,
        encodeNetgraphRmhook(hook), false));
}

Result<> NetgraphSocket::name(const std::string& path, const std::string& name)
{
    return noReply(sendMessage(path, NGM_GENERIC_COOKIE, NGM_NAME,
        encodeNetgraphName(name), false));
}

Result<> NetgraphSocket::shutdown(const std::string& path)
{
    return noReply(
        sendMessage(path, NGM_GENERIC_COOKIE, NGM_SHUTDOWN, {}, false));
}

Result<NetgraphEtherState> NetgraphSocket::etherState(const std::string& path)
{
    NetgraphEtherState state;
    auto ifname = sendMessage(path, NGM_ETHER_COOKIE, NGM_ETHER_GET_IFNAME,
        {}, true);
    if (!ifname)
        return std::unexpected(ifname.error());
    auto name = replyString(*ifname, "ether ifname");
    if (!name)
        return std::unexpected(name.error());
    state.interfaceName = *name;
    auto ifindex = sendMessage(path, NGM_ETHER_COOKIE, NGM_ETHER_GET_IFINDEX,
        {}, true);
    if (!ifindex)
        return std::unexpected(ifindex.error());
    auto index = replyUint32(*ifindex, "ether ifindex");
    if (!index)
        return std::unexpected(index.error());
    state.interfaceIndex = *index;
    auto enaddr = sendMessage(path, NGM_ETHER_COOKIE, NGM_ETHER_GET_ENADDR,
        {}, true);
    if (!enaddr)
        return std::unexpected(enaddr.error());
    auto mac = fromBytes<std::array<std::uint8_t, 6>>(*enaddr, "ether enaddr");
    if (!mac)
        return std::unexpected(mac.error());
    state.ethernetAddress = formatMacAddress(*mac);
    auto promisc = sendMessage(path, NGM_ETHER_COOKIE, NGM_ETHER_GET_PROMISC,
        {}, true);
    if (!promisc)
        return std::unexpected(promisc.error());
    auto promiscuous = replyBool(*promisc, "ether promisc");
    if (!promiscuous)
        return std::unexpected(promiscuous.error());
    state.promiscuous = *promiscuous;
    auto autosrc = sendMessage(path, NGM_ETHER_COOKIE, NGM_ETHER_GET_AUTOSRC,
        {}, true);
    if (!autosrc)
        return std::unexpected(autosrc.error());
    auto autoSource = replyBool(*autosrc, "ether autosrc");
    if (!autoSource)
        return std::unexpected(autoSource.error());
    state.autoSource = *autoSource;
    return state;
}

Result<> NetgraphSocket::etherSetPromiscuous(const std::string& path, bool value)
{
    return noReply(sendMessage(path, NGM_ETHER_COOKIE, NGM_ETHER_SET_PROMISC,
        int32Bytes(value ? 1 : 0), false));
}

Result<> NetgraphSocket::etherSetAutoSource(const std::string& path, bool value)
{
    return noReply(sendMessage(path, NGM_ETHER_COOKIE, NGM_ETHER_SET_AUTOSRC,
        int32Bytes(value ? 1 : 0), false));
}

namespace {

Result<> etherMacMessage(NetgraphSocket& socket, const std::string& path,
    std::uint32_t command, const std::string& mac)
{
    auto address = parseMacAddress(mac);
    if (!address)
        return fail("invalid MAC address: " + mac);
    return noReply(socket.sendMessage(path, NGM_ETHER_COOKIE, command,
        std::span<const std::uint8_t>(address->data(), address->size()), false));
}

} // namespace

Result<> NetgraphSocket::etherSetAddress(const std::string& path,
    const std::string& mac)
{
    return etherMacMessage(*this, path, NGM_ETHER_SET_ENADDR, mac);
}

Result<> NetgraphSocket::etherAddMulticast(const std::string& path,
    const std::string& mac)
{
    return etherMacMessage(*this, path, NGM_ETHER_ADD_MULTI, mac);
}

Result<> NetgraphSocket::etherDeleteMulticast(const std::string& path,
    const std::string& mac)
{
    return etherMacMessage(*this, path, NGM_ETHER_DEL_MULTI, mac);
}

Result<NetgraphIfaceState> NetgraphSocket::ifaceState(const std::string& path)
{
    NetgraphIfaceState state;
    auto ifname = sendMessage(path, NGM_IFACE_COOKIE, NGM_IFACE_GET_IFNAME,
        {}, true);
    if (!ifname)
        return std::unexpected(ifname.error());
    auto name = replyString(*ifname, "iface ifname");
    if (!name)
        return std::unexpected(name.error());
    state.interfaceName = *name;
    auto ifindex = sendMessage(path, NGM_IFACE_COOKIE, NGM_IFACE_GET_IFINDEX,
        {}, true);
    if (!ifindex)
        return std::unexpected(ifindex.error());
    auto index = replyUint32(*ifindex, "iface ifindex");
    if (!index)
        return std::unexpected(index.error());
    state.interfaceIndex = *index;
    return state;
}

Result<> NetgraphSocket::ifaceSetPointToPoint(const std::string& path,
    bool pointToPoint)
{
    return noReply(sendMessage(path, NGM_IFACE_COOKIE,
        pointToPoint ? NGM_IFACE_POINT2POINT : NGM_IFACE_BROADCAST, {},
        false));
}

Result<NetgraphBridgeConfig> NetgraphSocket::bridgeGetConfig(
    const std::string& path)
{
    auto reply = sendMessage(path, NGM_BRIDGE_COOKIE, NGM_BRIDGE_GET_CONFIG,
        {}, true);
    if (!reply)
        return std::unexpected(reply.error());
    auto config = fromBytes<struct ng_bridge_config>(*reply, "bridge config");
    if (!config)
        return std::unexpected(config.error());
    return NetgraphBridgeConfig { config->debugLevel, config->loopTimeout,
        config->maxStaleness, config->minStableAge };
}

Result<> NetgraphSocket::bridgeSetConfig(const std::string& path,
    const NetgraphBridgeConfig& config)
{
    struct ng_bridge_config raw {};
    raw.debugLevel = config.debugLevel;
    raw.loopTimeout = config.loopTimeout;
    raw.maxStaleness = config.maxStaleness;
    raw.minStableAge = config.minStableAge;
    return noReply(sendMessage(path, NGM_BRIDGE_COOKIE, NGM_BRIDGE_SET_CONFIG,
        toBytes(raw), false));
}

Result<> NetgraphSocket::bridgeSetPersistent(const std::string& path,
    bool persistent)
{
    return noReply(sendMessage(path, NGM_BRIDGE_COOKIE,
        NGM_BRIDGE_SET_PERSISTENT, int32Bytes(persistent ? 1 : 0), false));
}

Result<std::vector<NetgraphBridgeHost>> NetgraphSocket::bridgeGetTable(
    const std::string& path)
{
    auto reply = sendMessage(path, NGM_BRIDGE_COOKIE, NGM_BRIDGE_GET_TABLE,
        {}, true);
    if (!reply)
        return std::unexpected(reply.error());
    auto count = fromBytes<std::uint32_t>(*reply, "bridge table");
    if (!count)
        return std::unexpected(count.error());
    if (reply->size()
        < sizeof(std::uint32_t) + *count * sizeof(struct ng_bridge_hostent))
        return fail("netgraph bridge table reply truncated");
    std::vector<NetgraphBridgeHost> hosts;
    hosts.reserve(*count);
    for (std::uint32_t i = 0; i < *count; ++i) {
        struct ng_bridge_hostent entry {};
        std::memcpy(&entry,
            reply->data() + sizeof(std::uint32_t) + i * sizeof(entry),
            sizeof(entry));
        std::array<std::uint8_t, 6> address {};
        std::memcpy(address.data(), entry.addr, address.size());
        hosts.push_back({ formatMacAddress(address),
            fixedString(entry.hook, sizeof(entry.hook)), entry.age,
            entry.staleness });
    }
    return hosts;
}

Result<NetgraphBridgeLinkStats> NetgraphSocket::bridgeGetLinkStats(
    const std::string& path, std::uint32_t link)
{
    auto reply = sendMessage(path, NGM_BRIDGE_COOKIE, NGM_BRIDGE_GET_STATS,
        uint32Bytes(link), true);
    if (!reply)
        return std::unexpected(reply.error());
    auto stats = fromBytes<struct ng_bridge_link_stats>(*reply, "bridge stats");
    if (!stats)
        return std::unexpected(stats.error());
    return NetgraphBridgeLinkStats { stats->recvOctets, stats->recvPackets,
        stats->recvMulticasts, stats->recvBroadcasts, stats->recvUnknown,
        stats->recvRunts, stats->recvInvalid, stats->xmitOctets,
        stats->xmitPackets, stats->xmitMulticasts, stats->xmitBroadcasts,
        stats->loopDrops, stats->loopDetects, stats->memoryFailures };
}

namespace {

struct ng_vlan_filter vlanFilterOf(const NetgraphVlanFilter& filter)
{
    struct ng_vlan_filter raw {};
    copyFixed(raw.hook_name, filter.hook);
    raw.vid = filter.vid;
    raw.pcp = filter.pcp;
    raw.cfi = filter.cfi;
    return raw;
}

} // namespace

Result<std::vector<NetgraphVlanFilter>> NetgraphSocket::vlanGetTable(
    const std::string& path)
{
    auto reply = sendMessage(path, NGM_VLAN_COOKIE, NGM_VLAN_GET_TABLE, {},
        true);
    if (!reply)
        return std::unexpected(reply.error());
    auto count = fromBytes<std::uint32_t>(*reply, "vlan table");
    if (!count)
        return std::unexpected(count.error());
    if (reply->size()
        < sizeof(std::uint32_t) + *count * sizeof(struct ng_vlan_filter))
        return fail("netgraph vlan table reply truncated");
    std::vector<NetgraphVlanFilter> filters;
    filters.reserve(*count);
    for (std::uint32_t i = 0; i < *count; ++i) {
        struct ng_vlan_filter entry {};
        std::memcpy(&entry,
            reply->data() + sizeof(std::uint32_t) + i * sizeof(entry),
            sizeof(entry));
        filters.push_back({ fixedString(entry.hook_name, sizeof(entry.hook_name)),
            entry.vid, entry.pcp, entry.cfi });
    }
    return filters;
}

Result<> NetgraphSocket::vlanAddFilter(const std::string& path,
    const NetgraphVlanFilter& filter)
{
    return noReply(sendMessage(path, NGM_VLAN_COOKIE, NGM_VLAN_ADD_FILTER,
        toBytes(vlanFilterOf(filter)), false));
}

Result<> NetgraphSocket::vlanDeleteFilter(const std::string& path,
    const NetgraphVlanFilter& filter)
{
    return noReply(sendMessage(path, NGM_VLAN_COOKIE, NGM_VLAN_DEL_FILTER,
        toBytes(vlanFilterOf(filter)), false));
}

Result<std::uint32_t> NetgraphSocket::vlanGetEncap(const std::string& path)
{
    auto reply = sendMessage(path, NGM_VLAN_COOKIE, NGM_VLAN_GET_ENCAP, {},
        true);
    if (!reply)
        return std::unexpected(reply.error());
    return replyUint32(*reply, "vlan encap");
}

Result<> NetgraphSocket::vlanSetEncap(const std::string& path,
    std::uint32_t flags)
{
    return noReply(sendMessage(path, NGM_VLAN_COOKIE, NGM_VLAN_SET_ENCAP,
        uint32Bytes(flags), false));
}

Result<std::string> NetgraphSocket::pppoeGetMode(const std::string& path)
{
    auto reply = sendMessage(path, NGM_PPPOE_COOKIE, NGM_PPPOE_GETMODE, {},
        true);
    if (!reply)
        return std::unexpected(reply.error());
    return replyString(*reply, "pppoe mode");
}

Result<> NetgraphSocket::pppoeSetMode(const std::string& path,
    const std::string& mode)
{
    return noReply(sendMessage(path, NGM_PPPOE_COOKIE, NGM_PPPOE_SETMODE,
        stringBytes(mode), false));
}

Result<> NetgraphSocket::pppoeSetAddress(const std::string& path,
    const std::string& mac)
{
    auto address = parseMacAddress(mac);
    if (!address)
        return fail("invalid MAC address: " + mac);
    return noReply(sendMessage(path, NGM_PPPOE_COOKIE, NGM_PPPOE_SETENADDR,
        std::span<const std::uint8_t>(address->data(), address->size()),
        false));
}

Result<NetgraphPppoeStatus> NetgraphSocket::pppoeGetStatus(
    const std::string& path)
{
    auto reply = sendMessage(path, NGM_PPPOE_COOKIE, NGM_PPPOE_GET_STATUS,
        {}, true);
    if (!reply)
        return std::unexpected(reply.error());
    auto status = fromBytes<struct ngpppoestat>(*reply, "pppoe status");
    if (!status)
        return std::unexpected(status.error());
    return NetgraphPppoeStatus { status->packets_in, status->packets_out };
}

Result<> NetgraphSocket::pppoeSession(const std::string& path,
    NetgraphPppoeRole role, const std::string& hook,
    const std::string& serviceName)
{
    struct ngpppoe_init_data init {};
    copyFixed(init.hook, hook);
    init.data_len = static_cast<std::uint16_t>(serviceName.size());
    std::vector<std::uint8_t> payload = toBytes(init);
    payload.insert(payload.end(), serviceName.begin(), serviceName.end());
    const std::uint32_t command = role == NetgraphPppoeRole::Client
        ? NGM_PPPOE_CONNECT
        : role == NetgraphPppoeRole::Listen ? NGM_PPPOE_LISTEN
                                            : NGM_PPPOE_OFFER;
    return noReply(
        sendMessage(path, NGM_PPPOE_COOKIE, command, payload, false));
}

Result<> NetgraphSocket::socketSetLinger(const std::string& path, bool linger)
{
    return noReply(sendMessage(path, NGM_SOCKET_COOKIE,
        linger ? NGM_SOCK_CMD_LINGER : NGM_SOCK_CMD_NOLINGER, {}, false));
}

Result<> NetgraphSocket::ksocketBind(const std::string& path,
    const NetgraphSocketAddress& address)
{
    auto sockaddr = encodeNetgraphSockaddr(address);
    if (!sockaddr)
        return std::unexpected(sockaddr.error());
    return noReply(sendMessage(path, NGM_KSOCKET_COOKIE, NGM_KSOCKET_BIND,
        *sockaddr, false));
}

Result<> NetgraphSocket::ksocketConnect(const std::string& path,
    const NetgraphSocketAddress& address)
{
    auto sockaddr = encodeNetgraphSockaddr(address);
    if (!sockaddr)
        return std::unexpected(sockaddr.error());
    return noReply(sendMessage(path, NGM_KSOCKET_COOKIE, NGM_KSOCKET_CONNECT,
        *sockaddr, false));
}

Result<> NetgraphSocket::ksocketListen(const std::string& path,
    std::uint32_t backlog)
{
    return noReply(sendMessage(path, NGM_KSOCKET_COOKIE, NGM_KSOCKET_LISTEN,
        uint32Bytes(backlog), false));
}

Result<std::optional<NetgraphSocketAddress>> NetgraphSocket::ksocketGetName(
    const std::string& path, bool peer)
{
    auto reply = sendMessage(path, NGM_KSOCKET_COOKIE,
        peer ? NGM_KSOCKET_GETPEERNAME : NGM_KSOCKET_GETNAME, {}, true);
    if (!reply)
        return std::unexpected(reply.error());
    if (reply->empty())
        return std::optional<NetgraphSocketAddress> {};
    auto address = decodeNetgraphSockaddr(*reply);
    if (!address)
        return std::unexpected(address.error());
    return std::optional<NetgraphSocketAddress>(*address);
}

Result<> NetgraphSocket::bpfSetProgram(const std::string& path,
    const NetgraphBpfProgram& program)
{
    struct ng_bpf_hookprog header {};
    copyFixed(header.thisHook, program.hook);
    copyFixed(header.ifMatch, program.matchHook);
    copyFixed(header.ifNotMatch, program.notMatchHook);
    header.bpf_prog_len = static_cast<std::int32_t>(program.instructions.size());
    std::vector<std::uint8_t> payload = toBytes(header);
    for (const auto& instruction : program.instructions) {
        struct bpf_insn raw {};
        raw.code = instruction.code;
        raw.jt = instruction.jt;
        raw.jf = instruction.jf;
        raw.k = instruction.k;
        const auto bytes = toBytes(raw);
        payload.insert(payload.end(), bytes.begin(), bytes.end());
    }
    return noReply(sendMessage(path, NGM_BPF_COOKIE, NGM_BPF_SET_PROGRAM,
        payload, false));
}

Result<NetgraphBpfProgram> NetgraphSocket::bpfGetProgram(
    const std::string& path, const std::string& hook)
{
    auto reply = sendMessage(path, NGM_BPF_COOKIE, NGM_BPF_GET_PROGRAM,
        stringBytes(hook), true);
    if (!reply)
        return std::unexpected(reply.error());
    auto header = fromBytes<struct ng_bpf_hookprog>(*reply, "bpf program");
    if (!header)
        return std::unexpected(header.error());
    if (header->bpf_prog_len < 0
        || reply->size() < sizeof(struct ng_bpf_hookprog)
            + static_cast<std::size_t>(header->bpf_prog_len)
                * sizeof(struct bpf_insn))
        return fail("netgraph bpf program reply truncated");
    NetgraphBpfProgram program;
    program.hook = fixedString(header->thisHook, sizeof(header->thisHook));
    program.matchHook = fixedString(header->ifMatch, sizeof(header->ifMatch));
    program.notMatchHook = fixedString(header->ifNotMatch,
        sizeof(header->ifNotMatch));
    for (std::int32_t i = 0; i < header->bpf_prog_len; ++i) {
        struct bpf_insn raw {};
        std::memcpy(&raw,
            reply->data() + sizeof(struct ng_bpf_hookprog) + i * sizeof(raw),
            sizeof(raw));
        program.instructions.push_back({ raw.code, raw.jt, raw.jf, raw.k });
    }
    return program;
}

Result<NetgraphBpfHookStats> NetgraphSocket::bpfGetStats(
    const std::string& path, const std::string& hook)
{
    auto reply = sendMessage(path, NGM_BPF_COOKIE, NGM_BPF_GET_STATS,
        stringBytes(hook), true);
    if (!reply)
        return std::unexpected(reply.error());
    auto stats = fromBytes<struct ng_bpf_hookstat>(*reply, "bpf stats");
    if (!stats)
        return std::unexpected(stats.error());
    return NetgraphBpfHookStats { stats->recvFrames, stats->recvOctets,
        stats->recvMatchFrames, stats->recvMatchOctets, stats->xmitFrames,
        stats->xmitOctets };
}

Result<NetgraphOne2manyConfig> NetgraphSocket::one2manyGetConfig(
    const std::string& path)
{
    auto reply = sendMessage(path, NGM_ONE2MANY_COOKIE,
        NGM_ONE2MANY_GET_CONFIG, {}, true);
    if (!reply)
        return std::unexpected(reply.error());
    auto config = fromBytes<struct ng_one2many_config>(*reply, "one2many config");
    if (!config)
        return std::unexpected(config.error());
    NetgraphOne2manyConfig result;
    result.xmitAlg = static_cast<NetgraphOne2manyXmit>(config->xmitAlg);
    result.failAlg = static_cast<NetgraphOne2manyFail>(config->failAlg);
    for (const auto enabled : config->enabledLinks)
        result.enabledLinks.push_back(enabled != 0);
    return result;
}

Result<> NetgraphSocket::one2manySetConfig(const std::string& path,
    const NetgraphOne2manyConfig& config)
{
    static_assert(static_cast<std::uint32_t>(NetgraphOne2manyXmit::RoundRobin)
        == NG_ONE2MANY_XMIT_ROUNDROBIN);
    static_assert(static_cast<std::uint32_t>(NetgraphOne2manyXmit::All)
        == NG_ONE2MANY_XMIT_ALL);
    static_assert(static_cast<std::uint32_t>(NetgraphOne2manyXmit::Failover)
        == NG_ONE2MANY_XMIT_FAILOVER);
    static_assert(static_cast<std::uint32_t>(NetgraphOne2manyFail::Manual)
        == NG_ONE2MANY_FAIL_MANUAL);
    static_assert(static_cast<std::uint32_t>(NetgraphOne2manyFail::Notify)
        == NG_ONE2MANY_FAIL_NOTIFY);
    struct ng_one2many_config raw {};
    raw.xmitAlg = static_cast<std::uint32_t>(config.xmitAlg);
    raw.failAlg = static_cast<std::uint32_t>(config.failAlg);
    for (std::size_t i = 0;
         i < config.enabledLinks.size() && i < NG_ONE2MANY_MAX_LINKS; ++i)
        raw.enabledLinks[i] = config.enabledLinks[i] ? 1 : 0;
    return noReply(sendMessage(path, NGM_ONE2MANY_COOKIE,
        NGM_ONE2MANY_SET_CONFIG, toBytes(raw), false));
}

Result<NetgraphOne2manyLinkStats> NetgraphSocket::one2manyGetLinkStats(
    const std::string& path, std::int32_t link)
{
    auto reply = sendMessage(path, NGM_ONE2MANY_COOKIE, NGM_ONE2MANY_GET_STATS,
        int32Bytes(link), true);
    if (!reply)
        return std::unexpected(reply.error());
    auto stats = fromBytes<struct ng_one2many_link_stats>(*reply,
        "one2many stats");
    if (!stats)
        return std::unexpected(stats.error());
    return NetgraphOne2manyLinkStats { stats->recvOctets, stats->recvPackets,
        stats->xmitOctets, stats->xmitPackets, stats->memoryFailures };
}

Result<NetgraphTeeStats> NetgraphSocket::teeGetStats(const std::string& path)
{
    auto reply = sendMessage(path, NGM_TEE_COOKIE, NGM_TEE_GET_STATS, {}, true);
    if (!reply)
        return std::unexpected(reply.error());
    auto stats = fromBytes<struct ng_tee_stats>(*reply, "tee stats");
    if (!stats)
        return std::unexpected(stats.error());
    const auto hook = [](const struct ng_tee_hookstat& raw) {
        return NetgraphTeeHookStats { raw.inOctets, raw.inFrames, raw.outOctets,
            raw.outFrames };
    };
    return NetgraphTeeStats { hook(stats->right), hook(stats->left),
        hook(stats->right2left), hook(stats->left2right) };
}

} // namespace stelleri::kernel

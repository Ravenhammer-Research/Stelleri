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
#include <netgraph/ng_eiface.h>
#include <netgraph/ng_ppp.h>
#include <netgraph/ng_pptpgre.h>
#include <netgraph/ng_l2tp.h>
#include <netgraph/ng_cisco.h>
#include <netgraph/ng_etf.h>
#include <netgraph/ng_hub.h>
#include <netgraph/ng_hole.h>
#include <netgraph/ng_pipe.h>
#include <netgraph/ng_tcpmss.h>
#include <net/if_dl.h>
#include <sys/un.h>

#if __has_include(<net/if_atm.h>) && __has_include(<netgraph/atm/ng_atm.h>)
#include <net/if_atm.h>
#include <netgraph/atm/ng_atm.h>
#define STELLERI_HAS_NG_ATM 1
#else
#define STELLERI_HAS_NG_ATM 0
#endif

#include <algorithm>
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
    if (type == "iface")
        return "inet";
    if (type == "eiface")
        return "ether"; // ng_eiface's single hook, not "inet"
    if (type == "ppp")
        return "bypass";
    if (type == "pptpgre" || type == "l2tp")
        return "lower";
    if (type == "cisco" || type == "etf" || type == "frame_relay")
        return "downstream";
    if (type == "hub" || type == "hole")
        return "hook"; // any unique hook name is accepted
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
    if (type == "pipe")
        return "upper";
    if (type == "tcpmss")
        return "hook"; // arbitrary hook names, configured per hook
    return std::nullopt;
}

bool netgraphCreatable(const std::string& type)
{
    // ether nodes are created by the kernel per Ethernet interface
    // (and the module does not autoload); a socket node belongs to
    // the process holding the PF_NETGRAPH socket; atm nodes are
    // auto-created per natm interface, are persistent, and ignore
    // NGM_SHUTDOWN.
    return type != "ether" && type != "socket" && type != "atm";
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
    if (payload.size() < sizeof(std::uint32_t))
        return fail("netgraph node list reply too short");
    std::uint32_t count = 0;
    std::memcpy(&count, payload.data(), sizeof(count));
    const std::size_t needed = sizeof(std::uint32_t)
        + static_cast<std::size_t>(count) * sizeof(struct nodeinfo);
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
            { fixedString(info.type_name, sizeof(info.type_name)), info.numnodes });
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
    if (path.size() > sizeof(sockaddr_ng::sg_data))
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
    if (reply->size() < sizeof(struct ng_bpf_hookprog))
        return fail("netgraph bpf program reply too short");
    struct ng_bpf_hookprog header {};
    std::memcpy(&header, reply->data(), sizeof(struct ng_bpf_hookprog));
    if (header.bpf_prog_len < 0
        || reply->size() < sizeof(struct ng_bpf_hookprog)
            + static_cast<std::size_t>(header.bpf_prog_len)
                * sizeof(struct bpf_insn))
        return fail("netgraph bpf program reply truncated");
    NetgraphBpfProgram program;
    program.hook = fixedString(header.thisHook, sizeof(header.thisHook));
    program.matchHook = fixedString(header.ifMatch, sizeof(header.ifMatch));
    program.notMatchHook = fixedString(header.ifNotMatch,
        sizeof(header.ifNotMatch));
    for (std::int32_t i = 0; i < header.bpf_prog_len; ++i) {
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

namespace {

std::vector<std::uint8_t> uint16Bytes(std::uint16_t value)
{
    return toBytes(value);
}

struct ng_ppp_node_conf rawPppConfig(const NetgraphPppConfig& config)
{
    struct ng_ppp_node_conf raw {};
    raw.bund.mrru = config.bundle.mrru;
    raw.bund.enableMultilink = config.bundle.enableMultilink ? 1 : 0;
    raw.bund.recvShortSeq = config.bundle.recvShortSeq ? 1 : 0;
    raw.bund.xmitShortSeq = config.bundle.xmitShortSeq ? 1 : 0;
    raw.bund.enableRoundRobin = config.bundle.enableRoundRobin ? 1 : 0;
    raw.bund.enableIP = config.bundle.enableIp ? 1 : 0;
    raw.bund.enableIPv6 = config.bundle.enableIpv6 ? 1 : 0;
    raw.bund.enableAtalk = config.bundle.enableAtalk ? 1 : 0;
    raw.bund.enableIPX = config.bundle.enableIpx ? 1 : 0;
    raw.bund.enableCompression =
        static_cast<std::uint8_t>(config.bundle.compression);
    raw.bund.enableDecompression =
        static_cast<std::uint8_t>(config.bundle.decompression);
    raw.bund.enableEncryption = config.bundle.enableEncryption ? 1 : 0;
    raw.bund.enableDecryption = config.bundle.enableDecryption ? 1 : 0;
    raw.bund.enableVJCompression = config.bundle.enableVjCompression ? 1 : 0;
    raw.bund.enableVJDecompression =
        config.bundle.enableVjDecompression ? 1 : 0;
    for (std::size_t i = 0; i < config.links.size() && i < NG_PPP_MAX_LINKS;
         ++i) {
        raw.links[i].enableLink = config.links[i].enableLink ? 1 : 0;
        raw.links[i].enableProtoComp = config.links[i].enableProtoComp ? 1 : 0;
        raw.links[i].enableACFComp = config.links[i].enableAcfComp ? 1 : 0;
        raw.links[i].mru = config.links[i].mru;
        raw.links[i].latency = config.links[i].latencyMs;
        raw.links[i].bandwidth = config.links[i].bandwidth;
    }
    return raw;
}

NetgraphPppConfig pppConfigOf(const struct ng_ppp_node_conf& raw)
{
    NetgraphPppConfig config;
    config.bundle.mrru = raw.bund.mrru;
    config.bundle.enableMultilink = raw.bund.enableMultilink != 0;
    config.bundle.recvShortSeq = raw.bund.recvShortSeq != 0;
    config.bundle.xmitShortSeq = raw.bund.xmitShortSeq != 0;
    config.bundle.enableRoundRobin = raw.bund.enableRoundRobin != 0;
    config.bundle.enableIp = raw.bund.enableIP != 0;
    config.bundle.enableIpv6 = raw.bund.enableIPv6 != 0;
    config.bundle.enableAtalk = raw.bund.enableAtalk != 0;
    config.bundle.enableIpx = raw.bund.enableIPX != 0;
    config.bundle.compression =
        static_cast<NetgraphPppCompression>(raw.bund.enableCompression);
    config.bundle.decompression =
        static_cast<NetgraphPppCompression>(raw.bund.enableDecompression);
    config.bundle.enableEncryption = raw.bund.enableEncryption != 0;
    config.bundle.enableDecryption = raw.bund.enableDecryption != 0;
    config.bundle.enableVjCompression = raw.bund.enableVJCompression != 0;
    config.bundle.enableVjDecompression = raw.bund.enableVJDecompression != 0;
    for (std::size_t i = 0; i < config.links.size() && i < NG_PPP_MAX_LINKS;
         ++i) {
        config.links[i].enableLink = raw.links[i].enableLink != 0;
        config.links[i].enableProtoComp = raw.links[i].enableProtoComp != 0;
        config.links[i].enableAcfComp = raw.links[i].enableACFComp != 0;
        config.links[i].mru = raw.links[i].mru;
        config.links[i].latencyMs = raw.links[i].latency;
        config.links[i].bandwidth = raw.links[i].bandwidth;
    }
    return config;
}

} // namespace

std::vector<std::uint8_t> encodeNetgraphPppConfig(
    const NetgraphPppConfig& config)
{
    static_assert(static_cast<std::uint8_t>(NetgraphPppCompression::None)
        == NG_PPP_COMPRESS_NONE);
    static_assert(static_cast<std::uint8_t>(NetgraphPppCompression::Simple)
        == NG_PPP_COMPRESS_SIMPLE);
    static_assert(static_cast<std::uint8_t>(NetgraphPppCompression::Full)
        == NG_PPP_COMPRESS_FULL);
    static_assert(kNetgraphPppMaxLinks == NG_PPP_MAX_LINKS);
    return toBytes(rawPppConfig(config));
}

Result<NetgraphPppConfig> parseNetgraphPppConfig(
    std::span<const std::uint8_t> payload)
{
    auto raw = fromBytes<struct ng_ppp_node_conf>(payload, "ppp config");
    if (!raw)
        return std::unexpected(raw.error());
    return pppConfigOf(*raw);
}

std::vector<std::uint8_t> encodeNetgraphEtfFilter(
    const NetgraphEtfFilter& filter)
{
    struct ng_etffilter raw {};
    copyFixed(raw.matchhook, filter.hook);
    raw.ethertype = filter.ethertype;
    return toBytes(raw);
}

Result<std::vector<std::uint8_t>> encodeNetgraphCiscoConfig(
    const NetgraphCiscoConfig& config)
{
    struct ng_cisco_ipaddr raw {};
    if (::inet_pton(AF_INET, config.address.c_str(), &raw.ipaddr) != 1)
        return fail("netgraph cisco address is not numeric IPv4: "
            + config.address);
    if (::inet_pton(AF_INET, config.netmask.c_str(), &raw.netmask) != 1)
        return fail("netgraph cisco netmask is not numeric IPv4: "
            + config.netmask);
    return toBytes(raw);
}

Result<NetgraphCiscoConfig> parseNetgraphCiscoConfig(
    std::span<const std::uint8_t> payload)
{
    auto raw = fromBytes<struct ng_cisco_ipaddr>(payload, "cisco ipaddr");
    if (!raw)
        return std::unexpected(raw.error());
    char address[INET_ADDRSTRLEN] = {};
    char netmask[INET_ADDRSTRLEN] = {};
    if (::inet_ntop(AF_INET, &raw->ipaddr, address, sizeof(address)) == nullptr
        || ::inet_ntop(AF_INET, &raw->netmask, netmask, sizeof(netmask))
            == nullptr)
        return errnoFail("netgraph cisco inet_ntop");
    return NetgraphCiscoConfig { address, netmask };
}

Result<NetgraphEifaceState> NetgraphSocket::eifaceState(
    const std::string& path)
{
    auto reply = sendMessage(path, NGM_EIFACE_COOKIE, NGM_EIFACE_GET_IFNAME,
        {}, true);
    if (!reply)
        return std::unexpected(reply.error());
    auto name = replyString(*reply, "eiface ifname");
    if (!name)
        return std::unexpected(name.error());
    NetgraphEifaceState state;
    state.interfaceName = *name;
    // Link-level addresses are best-effort state: a node whose
    // kernel does not answer GET_IFADDRS still reports its name.
    if (auto addrs = sendMessage(path, NGM_EIFACE_COOKIE,
            NGM_EIFACE_GET_IFADDRS, {}, true)) {
        if (auto parsed = parseNetgraphEifaceIfaddrs(*addrs))
            state.linkAddresses = *parsed;
    }
    return state;
}

Result<> NetgraphSocket::eifaceSetAddress(const std::string& path,
    const std::string& mac)
{
    auto address = parseMacAddress(mac);
    if (!address)
        return fail("invalid MAC address: " + mac);
    return noReply(sendMessage(path, NGM_EIFACE_COOKIE, NGM_EIFACE_SET,
        std::span<const std::uint8_t>(address->data(), address->size()),
        false));
}

Result<NetgraphPppConfig> NetgraphSocket::pppGetConfig(
    const std::string& path)
{
    auto reply = sendMessage(path, NGM_PPP_COOKIE, NGM_PPP_GET_CONFIG, {},
        true);
    if (!reply)
        return std::unexpected(reply.error());
    return parseNetgraphPppConfig(*reply);
}

Result<> NetgraphSocket::pppSetConfig(const std::string& path,
    const NetgraphPppConfig& config)
{
    return noReply(sendMessage(path, NGM_PPP_COOKIE, NGM_PPP_SET_CONFIG,
        encodeNetgraphPppConfig(config), false));
}

Result<NetgraphPppLinkStats> NetgraphSocket::pppGetLinkStats(
    const std::string& path, std::uint16_t link)
{
    auto reply = sendMessage(path, NGM_PPP_COOKIE, NGM_PPP_GET_LINK_STATS64,
        uint16Bytes(link), true);
    if (!reply)
        return std::unexpected(reply.error());
    auto stats = fromBytes<struct ng_ppp_link_stat64>(*reply, "ppp stats");
    if (!stats)
        return std::unexpected(stats.error());
    return NetgraphPppLinkStats { stats->xmitFrames, stats->xmitOctets,
        stats->recvFrames, stats->recvOctets, stats->badProtos, stats->runts,
        stats->dupFragments, stats->dropFragments };
}

Result<NetgraphPptpgreConfig> NetgraphSocket::pptpgreGetConfig(
    const std::string& path, std::uint16_t cid)
{
    auto reply = sendMessage(path, NGM_PPTPGRE_COOKIE,
        NGM_PPTPGRE_GET_CONFIG, uint16Bytes(cid), true);
    if (!reply)
        return std::unexpected(reply.error());
    auto raw = fromBytes<struct ng_pptpgre_conf>(*reply, "pptpgre config");
    if (!raw)
        return std::unexpected(raw.error());
    return NetgraphPptpgreConfig { raw->enabled != 0,
        raw->enableDelayedAck != 0, raw->enableAlwaysAck != 0,
        raw->enableWindowing != 0, raw->cid, raw->peerCid, raw->recvWin,
        raw->peerPpd };
}

Result<> NetgraphSocket::pptpgreSetConfig(const std::string& path,
    const NetgraphPptpgreConfig& config)
{
    struct ng_pptpgre_conf raw {};
    raw.enabled = config.enabled ? 1 : 0;
    raw.enableDelayedAck = config.enableDelayedAck ? 1 : 0;
    raw.enableAlwaysAck = config.enableAlwaysAck ? 1 : 0;
    raw.enableWindowing = config.enableWindowing ? 1 : 0;
    raw.cid = config.cid;
    raw.peerCid = config.peerCid;
    raw.recvWin = config.recvWin;
    raw.peerPpd = config.peerPpd;
    return noReply(sendMessage(path, NGM_PPTPGRE_COOKIE,
        NGM_PPTPGRE_SET_CONFIG, toBytes(raw), false));
}

Result<NetgraphPptpgreStats> NetgraphSocket::pptpgreGetStats(
    const std::string& path)
{
    auto reply = sendMessage(path, NGM_PPTPGRE_COOKIE, NGM_PPTPGRE_GET_STATS,
        {}, true);
    if (!reply)
        return std::unexpected(reply.error());
    auto s = fromBytes<struct ng_pptpgre_stats>(*reply, "pptpgre stats");
    if (!s)
        return std::unexpected(s.error());
    return NetgraphPptpgreStats { s->xmitPackets, s->xmitOctets,
        s->xmitLoneAcks, s->xmitDrops, s->xmitTooBig, s->recvPackets,
        s->recvOctets, s->recvRunts, s->recvBadGRE, s->recvBadAcks,
        s->recvBadCID, s->recvOutOfOrder, s->recvDuplicates, s->recvLoneAcks,
        s->recvAckTimeouts, s->memoryFailures, s->recvReorderOverflow,
        s->recvReorderTimeouts };
}

Result<NetgraphL2tpConfig> NetgraphSocket::l2tpGetConfig(
    const std::string& path)
{
    auto reply = sendMessage(path, NGM_L2TP_COOKIE, NGM_L2TP_GET_CONFIG, {},
        true);
    if (!reply)
        return std::unexpected(reply.error());
    auto raw = fromBytes<struct ng_l2tp_config>(*reply, "l2tp config");
    if (!raw)
        return std::unexpected(raw.error());
    return NetgraphL2tpConfig { raw->enabled != 0, raw->match_id != 0,
        raw->tunnel_id, raw->peer_id, raw->peer_win, raw->rexmit_max,
        raw->rexmit_max_to };
}

Result<> NetgraphSocket::l2tpSetConfig(const std::string& path,
    const NetgraphL2tpConfig& config)
{
    struct ng_l2tp_config raw {};
    raw.enabled = config.enabled ? 1 : 0;
    raw.match_id = config.matchId ? 1 : 0;
    raw.tunnel_id = config.tunnelId;
    raw.peer_id = config.peerId;
    raw.peer_win = config.peerWin;
    raw.rexmit_max = config.rexmitMax;
    raw.rexmit_max_to = config.rexmitMaxToSec;
    return noReply(sendMessage(path, NGM_L2TP_COOKIE, NGM_L2TP_SET_CONFIG,
        toBytes(raw), false));
}

Result<NetgraphL2tpSessionConfig> NetgraphSocket::l2tpGetSessionConfig(
    const std::string& path, std::uint16_t sessionId)
{
    auto reply = sendMessage(path, NGM_L2TP_COOKIE,
        NGM_L2TP_GET_SESS_CONFIG, uint16Bytes(sessionId), true);
    if (!reply)
        return std::unexpected(reply.error());
    auto raw = fromBytes<struct ng_l2tp_sess_config>(*reply,
        "l2tp session config");
    if (!raw)
        return std::unexpected(raw.error());
    return NetgraphL2tpSessionConfig { raw->session_id, raw->peer_id,
        raw->control_dseq != 0, raw->enable_dseq != 0,
        raw->include_length != 0 };
}

Result<> NetgraphSocket::l2tpSetSessionConfig(const std::string& path,
    const NetgraphL2tpSessionConfig& config)
{
    struct ng_l2tp_sess_config raw {};
    raw.session_id = config.sessionId;
    raw.peer_id = config.peerId;
    raw.control_dseq = config.controlDseq ? 1 : 0;
    raw.enable_dseq = config.enableDseq ? 1 : 0;
    raw.include_length = config.includeLength ? 1 : 0;
    return noReply(sendMessage(path, NGM_L2TP_COOKIE,
        NGM_L2TP_SET_SESS_CONFIG, toBytes(raw), false));
}

Result<NetgraphL2tpStats> NetgraphSocket::l2tpGetStats(
    const std::string& path)
{
    auto reply = sendMessage(path, NGM_L2TP_COOKIE, NGM_L2TP_GET_STATS, {},
        true);
    if (!reply)
        return std::unexpected(reply.error());
    auto s = fromBytes<struct ng_l2tp_stats>(*reply, "l2tp stats");
    if (!s)
        return std::unexpected(s.error());
    return NetgraphL2tpStats { s->xmitPackets, s->xmitOctets, s->xmitZLBs,
        s->xmitDrops, s->xmitTooBig, s->xmitInvalid, s->xmitDataTooBig,
        s->xmitRetransmits, s->recvPackets, s->recvOctets, s->recvRunts,
        s->recvInvalid, s->recvWrongTunnel, s->recvUnknownSID, s->recvBadAcks,
        s->recvOutOfOrder, s->recvDuplicates, s->recvDataDrops, s->recvZLBs,
        s->memoryFailures };
}

Result<NetgraphL2tpSessionStats> NetgraphSocket::l2tpGetSessionStats(
    const std::string& path, std::uint16_t sessionId)
{
    auto reply = sendMessage(path, NGM_L2TP_COOKIE,
        NGM_L2TP_GET_SESSION_STATS, uint16Bytes(sessionId), true);
    if (!reply)
        return std::unexpected(reply.error());
    auto s = fromBytes<struct ng_l2tp_session_stats>(*reply,
        "l2tp session stats");
    if (!s)
        return std::unexpected(s.error());
    return NetgraphL2tpSessionStats { s->xmitPackets, s->xmitOctets,
        s->recvPackets, s->recvOctets };
}

Result<NetgraphCiscoConfig> NetgraphSocket::ciscoGetConfig(
    const std::string& path)
{
    auto reply = sendMessage(path, NGM_CISCO_COOKIE, NGM_CISCO_GET_IPADDR,
        {}, true);
    if (!reply)
        return std::unexpected(reply.error());
    return parseNetgraphCiscoConfig(*reply);
}

Result<> NetgraphSocket::ciscoSetConfig(const std::string& path,
    const NetgraphCiscoConfig& config)
{
    auto payload = encodeNetgraphCiscoConfig(config);
    if (!payload)
        return std::unexpected(payload.error());
    return noReply(sendMessage(path, NGM_CISCO_COOKIE, NGM_CISCO_SET_IPADDR,
        *payload, false));
}

Result<NetgraphCiscoStats> NetgraphSocket::ciscoGetStats(
    const std::string& path)
{
    auto reply = sendMessage(path, NGM_CISCO_COOKIE, NGM_CISCO_GET_STATUS,
        {}, true);
    if (!reply)
        return std::unexpected(reply.error());
    auto s = fromBytes<struct ng_cisco_stats>(*reply, "cisco stats");
    if (!s)
        return std::unexpected(s.error());
    return NetgraphCiscoStats { s->seqRetries, s->keepAlivePeriod };
}

Result<> NetgraphSocket::etfSetFilter(const std::string& path,
    const NetgraphEtfFilter& filter)
{
    return noReply(sendMessage(path, NGM_ETF_COOKIE, NGM_ETF_SET_FILTER,
        encodeNetgraphEtfFilter(filter), false));
}

Result<> NetgraphSocket::hubSetPersistent(const std::string& path)
{
    return noReply(sendMessage(path, NGM_HUB_COOKIE,
        NGM_HUB_SET_PERSISTENT, {}, false));
}

Result<NetgraphAtmState> NetgraphSocket::atmState(
    [[maybe_unused]] const std::string& path)
{
#if STELLERI_HAS_NG_ATM
    NetgraphAtmState state;
    auto ifname = sendMessage(path, NGM_ATM_COOKIE, NGM_ATM_GET_IFNAME, {},
        true);
    if (!ifname)
        return std::unexpected(ifname.error());
    auto name = replyString(*ifname, "atm ifname");
    if (!name)
        return std::unexpected(name.error());
    state.interfaceName = *name;
    auto reply = sendMessage(path, NGM_ATM_COOKIE, NGM_ATM_GET_CONFIG, {},
        true);
    if (!reply)
        return std::unexpected(reply.error());
    auto raw = fromBytes<struct ngm_atm_config>(*reply, "atm config");
    if (!raw)
        return std::unexpected(raw.error());
    state.pcr = raw->pcr;
    state.vpiBits = raw->vpi_bits;
    state.vciBits = raw->vci_bits;
    state.maxVpcs = raw->max_vpcs;
    state.maxVccs = raw->max_vccs;
    return state;
#else
    return fail("netgraph ATM not supported (missing netgraph ATM headers)");
#endif
}

Result<NetgraphEtfStats> NetgraphSocket::etfGetStats(const std::string& path)
{
    auto reply = sendMessage(path, NGM_ETF_COOKIE, NGM_ETF_GET_STATUS, {},
        true);
    if (!reply)
        return std::unexpected(reply.error());
    auto raw = fromBytes<struct ng_etfstat>(*reply, "etf stats");
    if (!raw)
        return std::unexpected(raw.error());
    return NetgraphEtfStats { raw->packets_in, raw->packets_out };
}

Result<NetgraphHoleHookStats> NetgraphSocket::holeGetStats(
    const std::string& path, const std::string& hook)
{
    // GET_STATS only: a state read must not clear the counters
    // (NGM_HOLE_GETCLR_STATS / CLR_STATS are never sent here).
    auto reply = sendMessage(path, NGM_HOLE_COOKIE, NGM_HOLE_GET_STATS,
        stringBytes(hook), true);
    if (!reply)
        return std::unexpected(reply.error());
    auto raw = fromBytes<struct ng_hole_hookstat>(*reply, "hole stats");
    if (!raw)
        return std::unexpected(raw.error());
    return NetgraphHoleHookStats { raw->frames, raw->octets };
}

std::vector<std::uint8_t> encodeNetgraphL2tpSeq(
    const NetgraphL2tpSeqConfig& config)
{
    struct ng_l2tp_seq_config raw {};
    raw.ns = config.ns;
    raw.nr = config.nr;
    raw.rack = config.rack;
    raw.xack = config.xack;
    return toBytes(raw);
}

Result<NetgraphL2tpSeqConfig> parseNetgraphL2tpSeq(
    std::span<const std::uint8_t> payload)
{
    auto raw = fromBytes<struct ng_l2tp_seq_config>(payload, "l2tp seq");
    if (!raw)
        return std::unexpected(raw.error());
    return NetgraphL2tpSeqConfig { raw->ns, raw->nr, raw->rack, raw->xack };
}

Result<> NetgraphSocket::l2tpSetSeq(const std::string& path,
    const NetgraphL2tpSeqConfig& config)
{
    return noReply(sendMessage(path, NGM_L2TP_COOKIE, NGM_L2TP_SET_SEQ,
        encodeNetgraphL2tpSeq(config), false));
}

Result<std::vector<std::string>> parseNetgraphEifaceIfaddrs(
    std::span<const std::uint8_t> payload)
{
    // The kernel copies each ifaddr's sockaddr with stride
    // SA_SIZE(sa) = max(sa_len, sizeof(sockaddr)); entries are
    // mostly sockaddr_dl (AF_LINK) but the list is the interface
    // address list, so non-link entries are skipped, not errors.
    std::vector<std::string> result;
    std::size_t offset = 0;
    while (offset < payload.size()) {
        if (payload.size() - offset < 2)
            return fail("netgraph eiface ifaddrs reply truncated");
        const std::size_t saLen = payload[offset];
        const std::size_t stride = std::max(saLen, sizeof(struct sockaddr));
        if (stride > payload.size() - offset) {
            // A final entry may be exactly sa_len when sa_len is
            // smaller than sizeof(sockaddr) only if the kernel
            // copied it that way, which it does not; treat a short
            // tail as truncation rather than guessing.
            return fail("netgraph eiface ifaddrs reply truncated");
        }
        const auto* sa = reinterpret_cast<const struct sockaddr*>(
            payload.data() + offset);
        if (sa->sa_family == AF_LINK
            && saLen >= sizeof(struct sockaddr_dl)) {
            const auto* sdl = reinterpret_cast<const struct sockaddr_dl*>(sa);
            if (sdl->sdl_alen == 6
                && static_cast<std::size_t>(sdl->sdl_nlen) + 6
                    <= saLen - offsetof(struct sockaddr_dl, sdl_data)) {
                std::array<std::uint8_t, 6> mac {};
                std::memcpy(mac.data(), sdl->sdl_data + sdl->sdl_nlen, 6);
                result.push_back(formatMacAddress(mac));
            }
        }
        offset += stride;
    }
    return result;
}

#if STELLERI_HAS_NG_ATM
namespace {

// net/if_atm.h name<->value mapping. Values come from the header
// constants, never hard-coded numbers.
struct AtmNameValue {
    const char* name;
    std::uint32_t value;
};

constexpr AtmNameValue kAtmFlags[] = {
    { "aal5", ATM_PH_AAL5 },
    { "llc-snap", ATM_PH_LLCSNAP },
    { "netgraph", ATM_FLAG_NG },
    { "harp", ATM_FLAG_HARP },
    { "no-rx", ATM_FLAG_NORX },
    { "no-tx", ATM_FLAG_NOTX },
    { "pvc", ATMIO_FLAG_PVC },
};

constexpr AtmNameValue kAtmAal[] = {
    { "aal0", ATMIO_AAL_0 },
    { "aal34", ATMIO_AAL_34 },
    { "aal5", ATMIO_AAL_5 },
    { "raw", ATMIO_AAL_RAW },
};

constexpr AtmNameValue kAtmTraffic[] = {
    { "ubr", ATMIO_TRAFFIC_UBR },
    { "cbr", ATMIO_TRAFFIC_CBR },
    { "abr", ATMIO_TRAFFIC_ABR },
    { "vbr", ATMIO_TRAFFIC_VBR },
};

template <std::size_t N>
std::optional<std::uint32_t> atmValue(const AtmNameValue (&table)[N],
    const std::string& name)
{
    for (const auto& entry : table) {
        if (name == entry.name)
            return entry.value;
    }
    return std::nullopt;
}

template <std::size_t N>
std::string atmName(const AtmNameValue (&table)[N], std::uint32_t value)
{
    for (const auto& entry : table) {
        if (value == entry.value)
            return entry.name;
    }
    return std::to_string(value);
}

NetgraphAtmTrafficParams atmParamsOf(const struct atmio_tparam& raw)
{
    return { raw.pcr, raw.scr, raw.mbs, raw.mcr, raw.icr, raw.tbe,
        raw.nrm, raw.trm, raw.cdf };
}

} // namespace

Result<std::vector<std::uint8_t>> encodeNetgraphAtmCpcsInit(
    const NetgraphAtmCpcsConfig& config)
{
    struct ngm_atm_cpcs_init raw {};
    copyFixed(raw.name, config.hook);
    for (const auto& flag : config.flags) {
        auto value = atmValue(kAtmFlags, flag);
        if (!value)
            return fail("unknown atm flag '" + flag + "'");
        raw.flags |= *value;
    }
    raw.vci = config.vci;
    raw.vpi = config.vpi;
    raw.rmtu = config.receiveMtu;
    raw.tmtu = config.transmitMtu;
    if (!config.aal.empty()) {
        auto value = atmValue(kAtmAal, config.aal);
        if (!value)
            return fail("unknown atm aal '" + config.aal + "'");
        raw.aal = static_cast<std::uint8_t>(*value);
    }
    if (!config.traffic.empty()) {
        auto value = atmValue(kAtmTraffic, config.traffic);
        if (!value)
            return fail("unknown atm traffic '" + config.traffic + "'");
        raw.traffic = static_cast<std::uint8_t>(*value);
    }
    raw.pcr = config.params.pcr;
    raw.scr = config.params.scr;
    raw.mbs = config.params.mbs;
    raw.mcr = config.params.mcr;
    raw.icr = config.params.icr;
    raw.tbe = config.params.tbe;
    raw.nrm = config.params.nrm;
    raw.trm = config.params.trm;
    raw.cdf = config.params.cdf;
    return toBytes(raw);
}

Result<std::vector<NetgraphAtmVcc>> parseNetgraphAtmVccs(
    std::span<const std::uint8_t> payload)
{
    // struct atmio_vcctable { uint32_t count; atmio_vcc vccs[]; }
    if (payload.size() < sizeof(std::uint32_t))
        return fail("netgraph atm vccs reply too short");
    std::uint32_t count = 0;
    std::memcpy(&count, payload.data(), sizeof(count));
    const std::size_t available =
        (payload.size() - sizeof(std::uint32_t)) / sizeof(struct atmio_vcc);
    if (count > available)
        return fail("netgraph atm vccs reply truncated (count "
            + std::to_string(count) + ", room for "
            + std::to_string(available) + ")");
    std::vector<NetgraphAtmVcc> result;
    for (std::uint32_t i = 0; i < count; ++i) {
        struct atmio_vcc raw {};
        std::memcpy(&raw,
            payload.data() + sizeof(std::uint32_t)
                + i * sizeof(struct atmio_vcc),
            sizeof(raw));
        NetgraphAtmVcc vcc;
        for (const auto& entry : kAtmFlags) {
            if ((raw.flags & entry.value) != 0)
                vcc.flags.emplace_back(entry.name);
        }
        vcc.vpi = raw.vpi;
        vcc.vci = raw.vci;
        vcc.receiveMtu = raw.rmtu;
        vcc.transmitMtu = raw.tmtu;
        vcc.aal = atmName(kAtmAal, raw.aal);
        vcc.traffic = atmName(kAtmTraffic, raw.traffic);
        vcc.params = atmParamsOf(raw.tparam);
        result.push_back(std::move(vcc));
    }
    return result;
}

Result<> NetgraphSocket::atmCpcsInit(const std::string& path,
    const NetgraphAtmCpcsConfig& config)
{
    auto payload = encodeNetgraphAtmCpcsInit(config);
    if (!payload)
        return std::unexpected(payload.error());
    return noReply(sendMessage(path, NGM_ATM_COOKIE, NGM_ATM_CPCS_INIT,
        *payload, false));
}

Result<> NetgraphSocket::atmCpcsTerm(const std::string& path,
    const std::string& hook)
{
    struct ngm_atm_cpcs_term raw {};
    copyFixed(raw.name, hook);
    return noReply(sendMessage(path, NGM_ATM_COOKIE, NGM_ATM_CPCS_TERM,
        toBytes(raw), false));
}

Result<std::vector<NetgraphAtmVcc>> NetgraphSocket::atmGetVccs(
    const std::string& path)
{
    auto reply = sendMessage(path, NGM_ATM_COOKIE, NGM_ATM_GET_VCCS, {},
        true);
    if (!reply)
        return std::unexpected(reply.error());
    return parseNetgraphAtmVccs(*reply);
}

Result<NetgraphAtmStats> NetgraphSocket::atmGetStats(const std::string& path)
{
    auto reply = sendMessage(path, NGM_ATM_COOKIE, NGM_ATM_GET_STATS, {},
        true);
    if (!reply)
        return std::unexpected(reply.error());
    auto raw = fromBytes<struct ngm_atm_stats>(*reply, "atm stats");
    if (!raw)
        return std::unexpected(raw.error());
    return NetgraphAtmStats { raw->in_packets, raw->in_errors,
        raw->out_packets, raw->out_errors };
}
#else
Result<std::vector<std::uint8_t>> encodeNetgraphAtmCpcsInit(
    [[maybe_unused]] const NetgraphAtmCpcsConfig& config)
{
    return fail("netgraph ATM not supported (missing netgraph ATM headers)");
}

Result<std::vector<NetgraphAtmVcc>> parseNetgraphAtmVccs(
    [[maybe_unused]] std::span<const std::uint8_t> payload)
{
    return fail("netgraph ATM not supported (missing netgraph ATM headers)");
}

Result<> NetgraphSocket::atmCpcsInit(
    [[maybe_unused]] const std::string& path,
    [[maybe_unused]] const NetgraphAtmCpcsConfig& config)
{
    return fail("netgraph ATM not supported (missing netgraph ATM headers)");
}

Result<> NetgraphSocket::atmCpcsTerm(
    [[maybe_unused]] const std::string& path,
    [[maybe_unused]] const std::string& hook)
{
    return fail("netgraph ATM not supported (missing netgraph ATM headers)");
}

Result<std::vector<NetgraphAtmVcc>> NetgraphSocket::atmGetVccs(
    [[maybe_unused]] const std::string& path)
{
    return fail("netgraph ATM not supported (missing netgraph ATM headers)");
}

Result<NetgraphAtmStats> NetgraphSocket::atmGetStats(
    [[maybe_unused]] const std::string& path)
{
    return fail("netgraph ATM not supported (missing netgraph ATM headers)");
}
#endif

namespace {

struct ng_pipe_hookcfg rawPipeHook(const NetgraphPipeHookConfig& config,
    const struct ng_pipe_hookcfg& base)
{
    struct ng_pipe_hookcfg raw = base;
    raw.bandwidth = config.bandwidth;
    raw.ber = config.ber;
    raw.qin_size_limit = config.qinSizeLimit;
    raw.qout_size_limit = config.qoutSizeLimit;
    raw.duplicate = config.duplicate;
    raw.fifo = config.fifo ? 1 : 0;
    raw.drr = config.drr;
    raw.wfq = config.wfq ? 1 : 0;
    raw.droptail = config.droptail ? 1 : 0;
    raw.drophead = config.drophead ? 1 : 0;
    return raw;
}

NetgraphPipeHookConfig pipeHookOf(const struct ng_pipe_hookcfg& raw)
{
    NetgraphPipeHookConfig config;
    config.bandwidth = raw.bandwidth;
    config.ber = raw.ber;
    config.qinSizeLimit = raw.qin_size_limit;
    config.qoutSizeLimit = raw.qout_size_limit;
    config.duplicate = raw.duplicate;
    config.fifo = raw.fifo != 0;
    config.drr = raw.drr;
    config.wfq = raw.wfq != 0;
    config.droptail = raw.droptail != 0;
    config.drophead = raw.drophead != 0;
    return config;
}

NetgraphPipeHookStats pipeStatsOf(const struct ng_pipe_hookstat& raw)
{
    return { raw.fwd_octets, raw.fwd_frames, raw.in_disc_octets,
        raw.in_disc_frames, raw.out_disc_octets, raw.out_disc_frames };
}

} // namespace

std::vector<std::uint8_t> encodeNetgraphPipeConfig(
    const NetgraphPipeConfig& config)
{
    struct ng_pipe_cfg raw {};
    raw.bandwidth = config.bandwidth;
    raw.delay = config.delayUsec;
    raw.header_offset = config.headerOffset;
    raw.overhead = config.overhead;
    raw.downstream = rawPipeHook(config.downstream, raw.downstream);
    raw.upstream = rawPipeHook(config.upstream, raw.upstream);
    return toBytes(raw);
}

Result<NetgraphPipeConfig> parseNetgraphPipeConfig(
    std::span<const std::uint8_t> payload)
{
    auto raw = fromBytes<struct ng_pipe_cfg>(payload, "pipe config");
    if (!raw)
        return std::unexpected(raw.error());
    NetgraphPipeConfig config;
    config.bandwidth = raw->bandwidth;
    config.delayUsec = raw->delay;
    config.headerOffset = raw->header_offset;
    config.overhead = raw->overhead;
    config.downstream = pipeHookOf(raw->downstream);
    config.upstream = pipeHookOf(raw->upstream);
    return config;
}

Result<NetgraphPipeConfig> NetgraphSocket::pipeGetConfig(
    const std::string& path)
{
    auto reply = sendMessage(path, NGM_PIPE_COOKIE, NGM_PIPE_GET_CFG, {},
        true);
    if (!reply)
        return std::unexpected(reply.error());
    return parseNetgraphPipeConfig(*reply);
}

Result<> NetgraphSocket::pipeSetConfig(const std::string& path,
    const NetgraphPipeConfig& config)
{
    // Merge over the kernel's current struct so hookcfg fields
    // this wrapper does not model keep their kernel values instead
    // of being zeroed by a set.
    auto reply = sendMessage(path, NGM_PIPE_COOKIE, NGM_PIPE_GET_CFG, {},
        true);
    struct ng_pipe_cfg raw {};
    if (reply) {
        if (auto current = fromBytes<struct ng_pipe_cfg>(*reply,
                "pipe config"))
            raw = *current;
    }
    raw.bandwidth = config.bandwidth;
    raw.delay = config.delayUsec;
    raw.header_offset = config.headerOffset;
    raw.overhead = config.overhead;
    raw.downstream = rawPipeHook(config.downstream, raw.downstream);
    raw.upstream = rawPipeHook(config.upstream, raw.upstream);
    return noReply(sendMessage(path, NGM_PIPE_COOKIE, NGM_PIPE_SET_CFG,
        toBytes(raw), false));
}

Result<NetgraphPipeStats> NetgraphSocket::pipeGetStats(
    const std::string& path)
{
    auto reply = sendMessage(path, NGM_PIPE_COOKIE, NGM_PIPE_GET_STATS, {},
        true);
    if (!reply)
        return std::unexpected(reply.error());
    auto raw = fromBytes<struct ng_pipe_stats>(*reply, "pipe stats");
    if (!raw)
        return std::unexpected(raw.error());
    return NetgraphPipeStats { pipeStatsOf(raw->downstream),
        pipeStatsOf(raw->upstream) };
}

std::vector<std::uint8_t> encodeNetgraphTcpmssConfig(
    const NetgraphTcpmssConfig& config)
{
    struct ng_tcpmss_config raw {};
    copyFixed(raw.inHook, config.inHook);
    copyFixed(raw.outHook, config.outHook);
    raw.maxMSS = config.maxMss;
    return toBytes(raw);
}

Result<> NetgraphSocket::tcpmssSetConfig(const std::string& path,
    const NetgraphTcpmssConfig& config)
{
    return noReply(sendMessage(path, NGM_TCPMSS_COOKIE, NGM_TCPMSS_CONFIG,
        encodeNetgraphTcpmssConfig(config), false));
}

Result<NetgraphTcpmssHookStats> NetgraphSocket::tcpmssGetStats(
    const std::string& path, const std::string& hook)
{
    auto reply = sendMessage(path, NGM_TCPMSS_COOKIE, NGM_TCPMSS_GET_STATS,
        stringBytes(hook), true);
    if (!reply)
        return std::unexpected(reply.error());
    auto raw = fromBytes<struct ng_tcpmss_hookstat>(*reply, "tcpmss stats");
    if (!raw)
        return std::unexpected(raw.error());
    return NetgraphTcpmssHookStats { raw->Octets, raw->Packets, raw->maxMSS,
        raw->SYNPkts, raw->FixedPkts };
}

// ---- PPP bypass-daemon protocol --------------------------------------

namespace {

std::string percentEncode(const std::string& value)
{
    static constexpr char kHex[] = "0123456789ABCDEF";
    std::string result;
    for (const unsigned char c : value) {
        const bool plain = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
            || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.'
            || c == '/' || c == ':';
        if (plain) {
            result += static_cast<char>(c);
        } else {
            result += '%';
            result += kHex[c >> 4];
            result += kHex[c & 0xf];
        }
    }
    return result;
}

Result<std::string> percentDecode(const std::string& value)
{
    const auto hex = [](char c) -> int {
        if (c >= '0' && c <= '9')
            return c - '0';
        if (c >= 'A' && c <= 'F')
            return c - 'A' + 10;
        if (c >= 'a' && c <= 'f')
            return c - 'a' + 10;
        return -1;
    };
    std::string result;
    for (std::size_t i = 0; i < value.size(); ++i) {
        if (value[i] != '%') {
            result += value[i];
            continue;
        }
        if (i + 2 >= value.size() || hex(value[i + 1]) < 0
            || hex(value[i + 2]) < 0)
            return fail("ppp daemon reply: bad percent-encoding in '"
                + value + "'");
        result += static_cast<char>(hex(value[i + 1]) * 16
            + hex(value[i + 2]));
        i += 2;
    }
    return result;
}

} // namespace

std::optional<std::string> PppDaemonReply::field(const std::string& key) const
{
    for (const auto& entry : fields) {
        if (entry.key == key)
            return entry.value;
    }
    return std::nullopt;
}

std::string encodePppDaemonRequest(const std::string& verb,
    const std::vector<PppDaemonField>& fields)
{
    std::string request = "STELLERI-PPP/1 " + verb + "\n";
    for (const auto& field : fields)
        request += field.key + "=" + percentEncode(field.value) + "\n";
    request += "END\n";
    return request;
}

Result<PppDaemonReply> parsePppDaemonReply(const std::string& text)
{
    PppDaemonReply reply;
    std::size_t pos = 0;
    bool first = true;
    while (pos < text.size()) {
        const std::size_t eol = text.find('\n', pos);
        std::string line = text.substr(pos,
            eol == std::string::npos ? std::string::npos : eol - pos);
        pos = eol == std::string::npos ? text.size() : eol + 1;
        if (!line.empty() && line.back() == '\r')
            line.pop_back();
        if (line.empty())
            continue;
        if (first) {
            first = false;
            if (line == "OK") {
                reply.ok = true;
                continue;
            }
            if (line.starts_with("ERR ")) {
                const std::string rest = line.substr(4);
                const std::size_t space = rest.find(' ');
                reply.errorCode = rest.substr(0, space);
                reply.errorMessage = space == std::string::npos
                    ? std::string {}
                    : rest.substr(space + 1);
                continue;
            }
            return fail("ppp daemon reply: expected OK or ERR, got '"
                + line + "'");
        }
        if (line == "END")
            break;
        const std::size_t eq = line.find('=');
        if (eq == std::string::npos || eq == 0)
            return fail("ppp daemon reply: malformed line '" + line + "'");
        auto value = percentDecode(line.substr(eq + 1));
        if (!value)
            return std::unexpected(value.error());
        reply.fields.push_back({ line.substr(0, eq), *value });
    }
    if (first)
        return fail("ppp daemon reply: empty");
    return reply;
}

Result<PppDaemonReply> pppDaemonRequest(const std::string& socketPath,
    const std::string& verb, const std::vector<PppDaemonField>& fields)
{
    if (socketPath.empty()
        || socketPath.size() >= sizeof(sockaddr_un::sun_path))
        return fail("ppp daemon socket path '" + socketPath
            + "' does not fit sun_path");
    UniqueFd fd(::socket(AF_UNIX, SOCK_STREAM, 0));
    if (!fd)
        return errnoFail("ppp daemon socket");
    sockaddr_un address {};
    address.sun_family = AF_UNIX;
    std::memcpy(address.sun_path, socketPath.data(), socketPath.size());
    if (::connect(fd.get(), reinterpret_cast<sockaddr*>(&address),
            sizeof(address))
        < 0)
        return fail("ppp bypass daemon at " + socketPath + ": "
                + std::strerror(errno)
                + " (the daemon owns PPP negotiation; stelleri does "
                  "not fall back to a config file)",
            errno);
    const std::string request = encodePppDaemonRequest(verb, fields);
    std::size_t sent = 0;
    while (sent < request.size()) {
        const ssize_t written = ::write(fd.get(), request.data() + sent,
            request.size() - sent);
        if (written < 0) {
            if (errno == EINTR)
                continue;
            return errnoFail("ppp daemon write " + socketPath);
        }
        sent += static_cast<std::size_t>(written);
    }
    ::shutdown(fd.get(), SHUT_WR);
    std::string text;
    const auto deadline = std::chrono::steady_clock::now()
        + std::chrono::seconds(5);
    while (text.size() <= 65536) {
        const auto remaining = std::chrono::duration_cast<
            std::chrono::milliseconds>(deadline
            - std::chrono::steady_clock::now());
        if (remaining.count() <= 0)
            return fail("ppp bypass daemon at " + socketPath
                + ": reply timed out after 5s");
        pollfd pfd {};
        pfd.fd = fd.get();
        pfd.events = POLLIN;
        const int ready = ::poll(&pfd, 1,
            static_cast<int>(remaining.count()));
        if (ready < 0) {
            if (errno == EINTR)
                continue;
            return errnoFail("ppp daemon poll " + socketPath);
        }
        if (ready == 0)
            return fail("ppp bypass daemon at " + socketPath
                + ": reply timed out after 5s");
        char buffer[4096];
        const ssize_t got = ::read(fd.get(), buffer, sizeof(buffer));
        if (got < 0) {
            if (errno == EINTR)
                continue;
            return errnoFail("ppp daemon read " + socketPath);
        }
        if (got == 0)
            break;
        text.append(buffer, static_cast<std::size_t>(got));
    }
    if (text.size() > 65536)
        return fail("ppp bypass daemon at " + socketPath
            + ": reply exceeds 64KiB");
    auto reply = parsePppDaemonReply(text);
    if (!reply)
        return std::unexpected(reply.error());
    if (!reply->ok)
        return fail("ppp bypass daemon at " + socketPath + " refused "
            + verb + ": " + reply->errorCode + " " + reply->errorMessage);
    return reply;
}

} // namespace stelleri::kernel

#pragma once

#include "core/Error.hpp"
#include "kernel/UniqueFd.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace stelleri::kernel {

/// FreeBSD netgraph(4) control-socket wrapper. This header knows the
/// kernel mechanism only -- nodes, hooks, NGM_* control messages and
/// the typed payloads of the common node types -- and nothing about
/// YANG; the plugin maps datastore data onto these calls. No ngctl,
/// no shell: every operation is a struct ng_mesg sent on a
/// PF_NETGRAPH/NG_CONTROL socket (netgraph/ng_message.h,
/// netgraph/ng_socket.h), with replies matched by token.

struct NetgraphNodeInfo {
    std::string name; // empty when unnamed
    std::string type;
    std::uint32_t id = 0;
    std::uint32_t hooks = 0;

    bool operator==(const NetgraphNodeInfo&) const = default;
};

struct NetgraphHookInfo {
    std::string hook;
    std::string peerHook;
    NetgraphNodeInfo peer;

    bool operator==(const NetgraphHookInfo&) const = default;
};

struct NetgraphTypeInfo {
    std::string name;
    std::uint32_t hooks = 0;

    bool operator==(const NetgraphTypeInfo&) const = default;
};

/// Name/hook/type validity per netgraph(4): 1..31 characters, no '.'
/// or ':' (path separators), no whitespace. A hook may contain '/'
/// (a ksocket hook is <family>/<type>/<proto>).
bool validNetgraphName(const std::string& name);
bool validNetgraphHook(const std::string& hook);
bool validNetgraphType(const std::string& type);

/// Control-message paths: "name:" for a named node, "[id]:" by ID,
/// ".:" for the control socket's own node.
std::string netgraphNodePath(const std::string& name);
std::string netgraphIdPath(std::uint32_t id);

/// A hook name the given type accepts for a freshly created node,
/// used as the peer hook of the creating NGM_MKPEER when the node
/// has no configured connection to create it through. Nullopt for
/// types that cannot be created on demand (ether, socket) and for
/// unknown types, whose creation hook only the type itself knows.
std::optional<std::string> netgraphCreationHook(const std::string& type);
/// Whether the type can be created with NGM_MKPEER at all. Ether
/// nodes are created by the kernel per interface and socket nodes by
/// the process holding the socket; both must already exist.
bool netgraphCreatable(const std::string& type);

// Pure payload encoders/parsers (the binary struct layouts of
// ng_message.h and friends), separated from the socket so they can
// be unit tested without a kernel.
std::vector<std::uint8_t> encodeNetgraphMkpeer(const std::string& type,
    const std::string& ourHook, const std::string& peerHook);
std::vector<std::uint8_t> encodeNetgraphConnect(const std::string& peerPath,
    const std::string& ourHook, const std::string& peerHook);
std::vector<std::uint8_t> encodeNetgraphRmhook(const std::string& hook);
std::vector<std::uint8_t> encodeNetgraphName(const std::string& name);
/// struct namelist (NGM_LISTNAMES / NGM_LISTNODES reply payload).
Result<std::vector<NetgraphNodeInfo>> parseNetgraphNodeList(
    std::span<const std::uint8_t> payload);
/// struct hooklist (NGM_LISTHOOKS reply payload): the node itself
/// plus one entry per connected hook.
struct NetgraphHookList {
    NetgraphNodeInfo node;
    std::vector<NetgraphHookInfo> hooks;
};
Result<NetgraphHookList> parseNetgraphHookList(
    std::span<const std::uint8_t> payload);
/// struct typelist (NGM_LISTTYPES reply payload).
Result<std::vector<NetgraphTypeInfo>> parseNetgraphTypeList(
    std::span<const std::uint8_t> payload);

std::optional<std::array<std::uint8_t, 6>> parseMacAddress(const std::string& text);
std::string formatMacAddress(const std::array<std::uint8_t, 6>& address);

/// A socket address for ksocket bind/connect: numeric IP + port.
struct NetgraphSocketAddress {
    std::string address;
    std::uint16_t port = 0;

    bool operator==(const NetgraphSocketAddress&) const = default;
};
/// struct sockaddr_in / sockaddr_in6 bytes for the address.
Result<std::vector<std::uint8_t>> encodeNetgraphSockaddr(
    const NetgraphSocketAddress& address);
Result<NetgraphSocketAddress> decodeNetgraphSockaddr(
    std::span<const std::uint8_t> payload);

// ---- Typed per-node-type payloads ------------------------------------

struct NetgraphEtherState {
    std::string interfaceName;
    std::uint32_t interfaceIndex = 0;
    std::string ethernetAddress;
    bool promiscuous = false;
    bool autoSource = false;
};

struct NetgraphIfaceState {
    std::string interfaceName;
    std::uint32_t interfaceIndex = 0;
};

struct NetgraphBridgeConfig {
    std::uint8_t debugLevel = 0;
    std::uint32_t loopTimeout = 0;
    std::uint32_t maxStaleness = 0;
    std::uint32_t minStableAge = 0;

    bool operator==(const NetgraphBridgeConfig&) const = default;
};

struct NetgraphBridgeHost {
    std::string address;
    std::string hook;
    std::uint16_t age = 0;
    std::uint16_t staleness = 0;
};

struct NetgraphBridgeLinkStats {
    std::uint64_t recvOctets = 0;
    std::uint64_t recvPackets = 0;
    std::uint64_t recvMulticasts = 0;
    std::uint64_t recvBroadcasts = 0;
    std::uint64_t recvUnknown = 0;
    std::uint64_t recvRunts = 0;
    std::uint64_t recvInvalid = 0;
    std::uint64_t xmitOctets = 0;
    std::uint64_t xmitPackets = 0;
    std::uint64_t xmitMulticasts = 0;
    std::uint64_t xmitBroadcasts = 0;
    std::uint64_t loopDrops = 0;
    std::uint64_t loopDetects = 0;
    std::uint64_t memoryFailures = 0;
};

struct NetgraphVlanFilter {
    std::string hook;
    std::uint16_t vid = 0;
    std::uint8_t pcp = 0;
    std::uint8_t cfi = 0;

    bool operator==(const NetgraphVlanFilter&) const = default;
};

struct NetgraphPppoeStatus {
    std::uint32_t packetsIn = 0;
    std::uint32_t packetsOut = 0;
};

enum class NetgraphPppoeRole {
    Client, // NGM_PPPOE_CONNECT
    Listen, // NGM_PPPOE_LISTEN
    Offer, // NGM_PPPOE_OFFER
};

struct NetgraphBpfInstruction {
    std::uint16_t code = 0;
    std::uint8_t jt = 0;
    std::uint8_t jf = 0;
    std::uint32_t k = 0;

    bool operator==(const NetgraphBpfInstruction&) const = default;
};

struct NetgraphBpfProgram {
    std::string hook;
    std::string matchHook; // empty drops matching data
    std::string notMatchHook; // empty drops non-matching data
    std::vector<NetgraphBpfInstruction> instructions;

    bool operator==(const NetgraphBpfProgram&) const = default;
};

struct NetgraphBpfHookStats {
    std::uint64_t recvFrames = 0;
    std::uint64_t recvOctets = 0;
    std::uint64_t recvMatchFrames = 0;
    std::uint64_t recvMatchOctets = 0;
    std::uint64_t xmitFrames = 0;
    std::uint64_t xmitOctets = 0;
};

enum class NetgraphOne2manyXmit {
    RoundRobin = 1, // NG_ONE2MANY_XMIT_ROUNDROBIN
    All = 2, // NG_ONE2MANY_XMIT_ALL
    Failover = 3, // NG_ONE2MANY_XMIT_FAILOVER
};

enum class NetgraphOne2manyFail {
    Manual = 1, // NG_ONE2MANY_FAIL_MANUAL
    Notify = 2, // NG_ONE2MANY_FAIL_NOTIFY
};

struct NetgraphOne2manyConfig {
    NetgraphOne2manyXmit xmitAlg = NetgraphOne2manyXmit::RoundRobin;
    NetgraphOne2manyFail failAlg = NetgraphOne2manyFail::Manual;
    /// enabledLinks[] by link index; missing entries are disabled.
    std::vector<bool> enabledLinks;

    bool operator==(const NetgraphOne2manyConfig&) const = default;
};

struct NetgraphOne2manyLinkStats {
    std::uint64_t recvOctets = 0;
    std::uint64_t recvPackets = 0;
    std::uint64_t xmitOctets = 0;
    std::uint64_t xmitPackets = 0;
    std::uint64_t memoryFailures = 0;
};

struct NetgraphTeeHookStats {
    std::uint64_t inOctets = 0;
    std::uint64_t inFrames = 0;
    std::uint64_t outOctets = 0;
    std::uint64_t outFrames = 0;
};

struct NetgraphTeeStats {
    NetgraphTeeHookStats right;
    NetgraphTeeHookStats left;
    NetgraphTeeHookStats right2left;
    NetgraphTeeHookStats left2right;
};

/// One netgraph control socket. The socket itself is a socket node;
/// creating a node is NGM_MKPEER from ".:" (this node) and the
/// temporary hook used for that is disconnected again once the new
/// node is named, so no hook to the control node remains.
class NetgraphSocket {
public:
    static Result<NetgraphSocket> open();

    NetgraphSocket(NetgraphSocket&&) noexcept = default;
    NetgraphSocket& operator=(NetgraphSocket&&) noexcept = default;
    NetgraphSocket(const NetgraphSocket&) = delete;
    NetgraphSocket& operator=(const NetgraphSocket&) = delete;

    /// Reply wait bound. A control message to a busy node queues in
    /// the kernel; on timeout the token is abandoned and a late
    /// reply is discarded by token mismatch on the next exchange.
    void setTimeoutMs(int timeoutMs) { m_timeoutMs = timeoutMs; }

    /// Send one control message; returns the reply payload when
    /// `expectReply`, else an empty payload. The kernel reports
    /// delivery errors (unknown path, hook in use, ...) as the
    /// sendto errno, which is preserved in Error::code.
    Result<std::vector<std::uint8_t>> sendMessage(const std::string& path,
        std::uint32_t cookie, std::uint32_t command,
        std::span<const std::uint8_t> payload, bool expectReply);

    // Generic graph operations (NGM_GENERIC_COOKIE).
    Result<std::vector<NetgraphNodeInfo>> listNodes(); // NGM_LISTNODES
    Result<std::vector<NetgraphTypeInfo>> listTypes(); // NGM_LISTTYPES
    Result<NetgraphNodeInfo> nodeInfo(const std::string& path);
    Result<NetgraphHookList> listHooks(const std::string& path);
    Result<> mkpeer(const std::string& path, const std::string& type,
        const std::string& ourHook, const std::string& peerHook);
    Result<> connect(const std::string& path, const std::string& peerPath,
        const std::string& ourHook, const std::string& peerHook);
    Result<> rmhook(const std::string& path, const std::string& hook);
    Result<> name(const std::string& path, const std::string& name);
    Result<> shutdown(const std::string& path);

    // ether (ng_ether.h)
    Result<NetgraphEtherState> etherState(const std::string& path);
    Result<> etherSetPromiscuous(const std::string& path, bool value);
    Result<> etherSetAutoSource(const std::string& path, bool value);
    Result<> etherSetAddress(const std::string& path, const std::string& mac);
    Result<> etherAddMulticast(const std::string& path, const std::string& mac);
    Result<> etherDeleteMulticast(const std::string& path, const std::string& mac);

    // iface (ng_iface.h)
    Result<NetgraphIfaceState> ifaceState(const std::string& path);
    Result<> ifaceSetPointToPoint(const std::string& path, bool pointToPoint);

    // bridge (ng_bridge.h)
    Result<NetgraphBridgeConfig> bridgeGetConfig(const std::string& path);
    Result<> bridgeSetConfig(const std::string& path,
        const NetgraphBridgeConfig& config);
    Result<> bridgeSetPersistent(const std::string& path, bool persistent);
    Result<std::vector<NetgraphBridgeHost>> bridgeGetTable(const std::string& path);
    /// Statistics for linkN (the argument is the link number).
    Result<NetgraphBridgeLinkStats> bridgeGetLinkStats(const std::string& path,
        std::uint32_t link);

    // vlan (ng_vlan.h)
    Result<std::vector<NetgraphVlanFilter>> vlanGetTable(const std::string& path);
    Result<> vlanAddFilter(const std::string& path, const NetgraphVlanFilter& filter);
    Result<> vlanDeleteFilter(const std::string& path,
        const NetgraphVlanFilter& filter);
    Result<std::uint32_t> vlanGetEncap(const std::string& path);
    Result<> vlanSetEncap(const std::string& path, std::uint32_t flags);

    // pppoe (ng_pppoe.h)
    Result<std::string> pppoeGetMode(const std::string& path);
    Result<> pppoeSetMode(const std::string& path, const std::string& mode);
    Result<> pppoeSetAddress(const std::string& path, const std::string& mac);
    Result<NetgraphPppoeStatus> pppoeGetStatus(const std::string& path);
    Result<> pppoeSession(const std::string& path, NetgraphPppoeRole role,
        const std::string& hook, const std::string& serviceName);

    // socket (ng_socket.h)
    Result<> socketSetLinger(const std::string& path, bool linger);

    // ksocket (ng_ksocket.h)
    Result<> ksocketBind(const std::string& path,
        const NetgraphSocketAddress& address);
    Result<> ksocketConnect(const std::string& path,
        const NetgraphSocketAddress& address);
    Result<> ksocketListen(const std::string& path, std::uint32_t backlog);
    /// NGM_KSOCKET_GETNAME / NGM_KSOCKET_GETPEERNAME; nullopt when the kernel reports no
    /// address (unbound local / unconnected peer).
    Result<std::optional<NetgraphSocketAddress>> ksocketGetName(
        const std::string& path, bool peer);

    // bpf (ng_bpf.h)
    Result<> bpfSetProgram(const std::string& path,
        const NetgraphBpfProgram& program);
    Result<NetgraphBpfProgram> bpfGetProgram(const std::string& path,
        const std::string& hook);
    Result<NetgraphBpfHookStats> bpfGetStats(const std::string& path,
        const std::string& hook);

    // one2many (ng_one2many.h)
    Result<NetgraphOne2manyConfig> one2manyGetConfig(const std::string& path);
    Result<> one2manySetConfig(const std::string& path,
        const NetgraphOne2manyConfig& config);
    /// Link -1 is the "one" link.
    Result<NetgraphOne2manyLinkStats> one2manyGetLinkStats(
        const std::string& path, std::int32_t link);

    // tee (ng_tee.h)
    Result<NetgraphTeeStats> teeGetStats(const std::string& path);

private:
    explicit NetgraphSocket(UniqueFd fd)
        : m_fd(std::move(fd))
    {
    }

    UniqueFd m_fd;
    std::uint32_t m_token = 0;
    int m_timeoutMs = 5000;
};

} // namespace stelleri::kernel

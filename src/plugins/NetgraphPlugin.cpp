#include "plugins/NetgraphPlugin.hpp"

#include "core/YangUtils.hpp"
#include "kernel/Interface.hpp" // base64Decode for keystore secrets

#include <libyang-cpp/Context.hpp>
#include <libyang-cpp/Enum.hpp>

#include <algorithm>
#include <map>
#include <set>
#include <utility>

namespace stelleri {
namespace {

constexpr const char* kModule = "stelleri-netgraph";
constexpr const char* kRootPath = "/stelleri-netgraph:netgraph";

using kernel::NetgraphNodeInfo;

// ---- Real session over one control socket ----------------------------

class SocketSession : public NetgraphSession {
public:
    explicit SocketSession(kernel::NetgraphSocket socket)
        : m_socket(std::move(socket))
    {
    }

    Result<std::vector<NetgraphNodeInfo>> listNodes() override
    {
        return m_socket.listNodes();
    }
    Result<std::vector<kernel::NetgraphTypeInfo>> listTypes() override
    {
        return m_socket.listTypes();
    }
    Result<kernel::NetgraphHookList> listHooks(const NetgraphNodeInfo& node) override
    {
        return m_socket.listHooks(node.name.empty()
                ? kernel::netgraphIdPath(node.id)
                : kernel::netgraphNodePath(node.name));
    }
    Result<> createNode(const std::string& name, const std::string& type,
        const std::string& creationHook) override
    {
        // MKPEER from the control socket's own node through a
        // temporary hook, name the new node through that hook, then
        // disconnect it: no hook to the control node remains, and
        // the creation hook on the new node is free again.
        // Short fixed name: the path ".:<hook>" must fit
        // sockaddr_ng sg_data[32], and creates are sequential on
        // this socket, disconnecting the hook each time.
        const std::string tempHook = "stelleri-tmp";
        if (auto result = m_socket.mkpeer(".:", type, tempHook, creationHook);
            !result)
            return result;
        const std::string path = ".:" + tempHook;
        if (auto result = m_socket.name(path, name); !result) {
            // Unnamed and hooked only to us: shutting it down through
            // the temporary hook is the cleanup.
            [[maybe_unused]] auto cleanup = m_socket.shutdown(path);
            return result;
        }
        return m_socket.rmhook(".:", tempHook);
    }
    Result<> shutdownNode(const std::string& name) override
    {
        return m_socket.shutdown(kernel::netgraphNodePath(name));
    }
    Result<> connect(const std::string& node, const std::string& hook,
        const std::string& peerNode, const std::string& peerHook) override
    {
        return m_socket.connect(kernel::netgraphNodePath(node),
            kernel::netgraphNodePath(peerNode), hook, peerHook);
    }
    Result<> disconnect(const std::string& node, const std::string& hook) override
    {
        return m_socket.rmhook(kernel::netgraphNodePath(node), hook);
    }

    Result<kernel::NetgraphEtherState> etherState(const std::string& name) override
    {
        return m_socket.etherState(kernel::netgraphNodePath(name));
    }
    Result<> etherSetPromiscuous(const std::string& name, bool value) override
    {
        return m_socket.etherSetPromiscuous(kernel::netgraphNodePath(name), value);
    }
    Result<> etherSetAutoSource(const std::string& name, bool value) override
    {
        return m_socket.etherSetAutoSource(kernel::netgraphNodePath(name), value);
    }
    Result<> etherSetAddress(const std::string& name,
        const std::string& mac) override
    {
        return m_socket.etherSetAddress(kernel::netgraphNodePath(name), mac);
    }
    Result<> etherAddMulticast(const std::string& name,
        const std::string& mac) override
    {
        return m_socket.etherAddMulticast(kernel::netgraphNodePath(name), mac);
    }
    Result<> etherDeleteMulticast(const std::string& name,
        const std::string& mac) override
    {
        return m_socket.etherDeleteMulticast(kernel::netgraphNodePath(name), mac);
    }
    Result<kernel::NetgraphIfaceState> ifaceState(const std::string& name) override
    {
        return m_socket.ifaceState(kernel::netgraphNodePath(name));
    }
    Result<> ifaceSetPointToPoint(const std::string& name,
        bool pointToPoint) override
    {
        return m_socket.ifaceSetPointToPoint(kernel::netgraphNodePath(name),
            pointToPoint);
    }
    Result<kernel::NetgraphBridgeConfig> bridgeGetConfig(
        const std::string& name) override
    {
        return m_socket.bridgeGetConfig(kernel::netgraphNodePath(name));
    }
    Result<> bridgeSetConfig(const std::string& name,
        const kernel::NetgraphBridgeConfig& config) override
    {
        return m_socket.bridgeSetConfig(kernel::netgraphNodePath(name), config);
    }
    Result<> bridgeSetPersistent(const std::string& name, bool persistent) override
    {
        return m_socket.bridgeSetPersistent(kernel::netgraphNodePath(name),
            persistent);
    }
    Result<std::vector<kernel::NetgraphBridgeHost>> bridgeGetTable(
        const std::string& name) override
    {
        return m_socket.bridgeGetTable(kernel::netgraphNodePath(name));
    }
    Result<kernel::NetgraphBridgeLinkStats> bridgeGetLinkStats(
        const std::string& name, std::uint32_t link) override
    {
        return m_socket.bridgeGetLinkStats(kernel::netgraphNodePath(name), link);
    }
    Result<std::vector<kernel::NetgraphVlanFilter>> vlanGetTable(
        const std::string& name) override
    {
        return m_socket.vlanGetTable(kernel::netgraphNodePath(name));
    }
    Result<> vlanAddFilter(const std::string& name,
        const kernel::NetgraphVlanFilter& filter) override
    {
        return m_socket.vlanAddFilter(kernel::netgraphNodePath(name), filter);
    }
    Result<> vlanDeleteFilter(const std::string& name,
        const kernel::NetgraphVlanFilter& filter) override
    {
        return m_socket.vlanDeleteFilter(kernel::netgraphNodePath(name), filter);
    }
    Result<std::uint32_t> vlanGetEncap(const std::string& name) override
    {
        return m_socket.vlanGetEncap(kernel::netgraphNodePath(name));
    }
    Result<> vlanSetEncap(const std::string& name, std::uint32_t flags) override
    {
        return m_socket.vlanSetEncap(kernel::netgraphNodePath(name), flags);
    }
    Result<std::string> pppoeGetMode(const std::string& name) override
    {
        return m_socket.pppoeGetMode(kernel::netgraphNodePath(name));
    }
    Result<> pppoeSetMode(const std::string& name,
        const std::string& mode) override
    {
        return m_socket.pppoeSetMode(kernel::netgraphNodePath(name), mode);
    }
    Result<> pppoeSetAddress(const std::string& name,
        const std::string& mac) override
    {
        return m_socket.pppoeSetAddress(kernel::netgraphNodePath(name), mac);
    }
    Result<kernel::NetgraphPppoeStatus> pppoeGetStatus(
        const std::string& name) override
    {
        return m_socket.pppoeGetStatus(kernel::netgraphNodePath(name));
    }
    Result<> pppoeSession(const std::string& name, kernel::NetgraphPppoeRole role,
        const std::string& hook, const std::string& serviceName) override
    {
        return m_socket.pppoeSession(kernel::netgraphNodePath(name), role, hook,
            serviceName);
    }
    Result<> socketSetLinger(const std::string& name, bool linger) override
    {
        return m_socket.socketSetLinger(kernel::netgraphNodePath(name), linger);
    }
    Result<> ksocketBind(const std::string& name,
        const kernel::NetgraphSocketAddress& address) override
    {
        return m_socket.ksocketBind(kernel::netgraphNodePath(name), address);
    }
    Result<> ksocketConnect(const std::string& name,
        const kernel::NetgraphSocketAddress& address) override
    {
        return m_socket.ksocketConnect(kernel::netgraphNodePath(name), address);
    }
    Result<> ksocketListen(const std::string& name,
        std::uint32_t backlog) override
    {
        return m_socket.ksocketListen(kernel::netgraphNodePath(name), backlog);
    }
    Result<std::optional<kernel::NetgraphSocketAddress>> ksocketGetName(
        const std::string& name, bool peer) override
    {
        return m_socket.ksocketGetName(kernel::netgraphNodePath(name), peer);
    }
    Result<> bpfSetProgram(const std::string& name,
        const kernel::NetgraphBpfProgram& program) override
    {
        return m_socket.bpfSetProgram(kernel::netgraphNodePath(name), program);
    }
    Result<kernel::NetgraphBpfProgram> bpfGetProgram(const std::string& name,
        const std::string& hook) override
    {
        return m_socket.bpfGetProgram(kernel::netgraphNodePath(name), hook);
    }
    Result<kernel::NetgraphBpfHookStats> bpfGetStats(const std::string& name,
        const std::string& hook) override
    {
        return m_socket.bpfGetStats(kernel::netgraphNodePath(name), hook);
    }
    Result<kernel::NetgraphOne2manyConfig> one2manyGetConfig(
        const std::string& name) override
    {
        return m_socket.one2manyGetConfig(kernel::netgraphNodePath(name));
    }
    Result<> one2manySetConfig(const std::string& name,
        const kernel::NetgraphOne2manyConfig& config) override
    {
        return m_socket.one2manySetConfig(kernel::netgraphNodePath(name), config);
    }
    Result<kernel::NetgraphOne2manyLinkStats> one2manyGetLinkStats(
        const std::string& name, std::int32_t link) override
    {
        return m_socket.one2manyGetLinkStats(kernel::netgraphNodePath(name), link);
    }
    Result<kernel::NetgraphTeeStats> teeGetStats(const std::string& name) override
    {
        return m_socket.teeGetStats(kernel::netgraphNodePath(name));
    }

    Result<kernel::NetgraphEifaceState> eifaceState(
        const std::string& name) override
    {
        return m_socket.eifaceState(kernel::netgraphNodePath(name));
    }
    Result<> eifaceSetAddress(const std::string& name,
        const std::string& mac) override
    {
        return m_socket.eifaceSetAddress(kernel::netgraphNodePath(name), mac);
    }
    Result<kernel::NetgraphPppConfig> pppGetConfig(
        const std::string& name) override
    {
        return m_socket.pppGetConfig(kernel::netgraphNodePath(name));
    }
    Result<> pppSetConfig(const std::string& name,
        const kernel::NetgraphPppConfig& config) override
    {
        return m_socket.pppSetConfig(kernel::netgraphNodePath(name), config);
    }
    Result<kernel::NetgraphPppLinkStats> pppGetLinkStats(
        const std::string& name, std::uint16_t link) override
    {
        return m_socket.pppGetLinkStats(kernel::netgraphNodePath(name), link);
    }
    Result<kernel::NetgraphPptpgreConfig> pptpgreGetConfig(
        const std::string& name, std::uint16_t cid) override
    {
        return m_socket.pptpgreGetConfig(kernel::netgraphNodePath(name), cid);
    }
    Result<> pptpgreSetConfig(const std::string& name,
        const kernel::NetgraphPptpgreConfig& config) override
    {
        return m_socket.pptpgreSetConfig(kernel::netgraphNodePath(name),
            config);
    }
    Result<kernel::NetgraphPptpgreStats> pptpgreGetStats(
        const std::string& name) override
    {
        return m_socket.pptpgreGetStats(kernel::netgraphNodePath(name));
    }
    Result<kernel::NetgraphL2tpConfig> l2tpGetConfig(
        const std::string& name) override
    {
        return m_socket.l2tpGetConfig(kernel::netgraphNodePath(name));
    }
    Result<> l2tpSetConfig(const std::string& name,
        const kernel::NetgraphL2tpConfig& config) override
    {
        return m_socket.l2tpSetConfig(kernel::netgraphNodePath(name), config);
    }
    Result<kernel::NetgraphL2tpSessionConfig> l2tpGetSessionConfig(
        const std::string& name, std::uint16_t sessionId) override
    {
        return m_socket.l2tpGetSessionConfig(kernel::netgraphNodePath(name),
            sessionId);
    }
    Result<> l2tpSetSessionConfig(const std::string& name,
        const kernel::NetgraphL2tpSessionConfig& config) override
    {
        return m_socket.l2tpSetSessionConfig(kernel::netgraphNodePath(name),
            config);
    }
    Result<kernel::NetgraphL2tpStats> l2tpGetStats(
        const std::string& name) override
    {
        return m_socket.l2tpGetStats(kernel::netgraphNodePath(name));
    }
    Result<kernel::NetgraphL2tpSessionStats> l2tpGetSessionStats(
        const std::string& name, std::uint16_t sessionId) override
    {
        return m_socket.l2tpGetSessionStats(kernel::netgraphNodePath(name),
            sessionId);
    }
    Result<kernel::NetgraphCiscoConfig> ciscoGetConfig(
        const std::string& name) override
    {
        return m_socket.ciscoGetConfig(kernel::netgraphNodePath(name));
    }
    Result<> ciscoSetConfig(const std::string& name,
        const kernel::NetgraphCiscoConfig& config) override
    {
        return m_socket.ciscoSetConfig(kernel::netgraphNodePath(name), config);
    }
    Result<kernel::NetgraphCiscoStats> ciscoGetStats(
        const std::string& name) override
    {
        return m_socket.ciscoGetStats(kernel::netgraphNodePath(name));
    }
    Result<> etfSetFilter(const std::string& name,
        const kernel::NetgraphEtfFilter& filter) override
    {
        return m_socket.etfSetFilter(kernel::netgraphNodePath(name), filter);
    }
    Result<> hubSetPersistent(const std::string& name) override
    {
        return m_socket.hubSetPersistent(kernel::netgraphNodePath(name));
    }
    Result<kernel::NetgraphEtfStats> etfGetStats(
        const std::string& name) override
    {
        return m_socket.etfGetStats(kernel::netgraphNodePath(name));
    }
    Result<kernel::NetgraphHoleHookStats> holeGetStats(
        const std::string& name, const std::string& hook) override
    {
        return m_socket.holeGetStats(kernel::netgraphNodePath(name), hook);
    }
    Result<> l2tpSetSeq(const std::string& name,
        const kernel::NetgraphL2tpSeqConfig& config) override
    {
        return m_socket.l2tpSetSeq(kernel::netgraphNodePath(name), config);
    }
    Result<kernel::NetgraphAtmState> atmState(const std::string& name) override
    {
        return m_socket.atmState(kernel::netgraphNodePath(name));
    }
    Result<> atmCpcsInit(const std::string& name,
        const kernel::NetgraphAtmCpcsConfig& config) override
    {
        return m_socket.atmCpcsInit(kernel::netgraphNodePath(name), config);
    }
    Result<> atmCpcsTerm(const std::string& name,
        const std::string& hook) override
    {
        return m_socket.atmCpcsTerm(kernel::netgraphNodePath(name), hook);
    }
    Result<std::vector<kernel::NetgraphAtmVcc>> atmGetVccs(
        const std::string& name) override
    {
        return m_socket.atmGetVccs(kernel::netgraphNodePath(name));
    }
    Result<kernel::NetgraphAtmStats> atmGetStats(
        const std::string& name) override
    {
        return m_socket.atmGetStats(kernel::netgraphNodePath(name));
    }
    Result<kernel::NetgraphPipeConfig> pipeGetConfig(
        const std::string& name) override
    {
        return m_socket.pipeGetConfig(kernel::netgraphNodePath(name));
    }
    Result<> pipeSetConfig(const std::string& name,
        const kernel::NetgraphPipeConfig& config) override
    {
        return m_socket.pipeSetConfig(kernel::netgraphNodePath(name), config);
    }
    Result<kernel::NetgraphPipeStats> pipeGetStats(
        const std::string& name) override
    {
        return m_socket.pipeGetStats(kernel::netgraphNodePath(name));
    }
    Result<> tcpmssSetConfig(const std::string& name,
        const kernel::NetgraphTcpmssConfig& config) override
    {
        return m_socket.tcpmssSetConfig(kernel::netgraphNodePath(name),
            config);
    }
    Result<kernel::NetgraphTcpmssHookStats> tcpmssGetStats(
        const std::string& name, const std::string& hook) override
    {
        return m_socket.tcpmssGetStats(kernel::netgraphNodePath(name), hook);
    }

private:
    kernel::NetgraphSocket m_socket;
};

// ---- Desired graph parsed from the datastore -------------------------

struct DesiredNode {
    std::string name;
    std::string type;
    bool managed = true;
    bool manageHooks = true;
    std::optional<std::string> interfaceName;

    // Typed parameters; presence of the container/leaf is what the
    // operator configured, absent leaves are left alone.
    bool hasEther = false;
    std::optional<bool> etherPromiscuous;
    std::optional<bool> etherAutoSource;
    std::optional<std::string> etherAddress;
    std::vector<std::string> etherMulticast;
    bool hasIface = false;
    std::optional<bool> ifacePointToPoint;
    bool hasBridge = false;
    std::optional<std::uint32_t> bridgeDebugLevel;
    std::optional<std::uint32_t> bridgeLoopTimeout;
    std::optional<std::uint32_t> bridgeMaxStaleness;
    std::optional<std::uint32_t> bridgeMinStableAge;
    std::optional<bool> bridgePersistent;
    bool hasVlan = false;
    std::optional<bool> vlanEncapFromFilter;
    std::optional<bool> vlanEncapFromNomatch;
    std::vector<kernel::NetgraphVlanFilter> vlanFilters;
    bool hasPppoe = false;
    std::optional<std::string> pppoeMode; // YANG form: standard | three-com
    std::optional<std::string> pppoeAddress;
    struct Session {
        std::string hook;
        std::string role;
        std::optional<std::string> serviceName;
        bool operator==(const Session&) const = default;
    };
    std::vector<Session> pppoeSessions;
    bool hasSocket = false;
    std::optional<bool> socketLinger;
    bool hasKsocket = false;
    std::optional<std::uint32_t> ksocketFamily;
    std::optional<std::uint32_t> ksocketType;
    std::optional<std::uint32_t> ksocketProtocol;
    std::optional<std::string> ksocketBindAddress;
    std::optional<std::uint32_t> ksocketBindPort;
    std::optional<std::string> ksocketConnectAddress;
    std::optional<std::uint32_t> ksocketConnectPort;
    std::optional<std::uint32_t> ksocketListenBacklog;
    bool hasBpf = false;
    std::vector<kernel::NetgraphBpfProgram> bpfPrograms;
    bool hasOne2many = false;
    std::optional<std::string> one2manyXmit;
    std::optional<std::string> one2manyFail;
    std::vector<std::uint32_t> one2manyEnabledLinks;

    bool hasEiface = false;
    std::optional<std::string> eifaceAddress;
    bool hasPpp = false;
    // Presence-tracked partial config: absent leaves keep the
    // kernel's current value (read via get-config, merged, and
    // set-config sent only if the merge differs).
    struct PppDesired {
        std::optional<std::uint32_t> mrru;
        std::optional<bool> multilink, recvShortSeq, xmitShortSeq, roundRobin;
        std::optional<bool> enableIp, enableIpv6, enableAtalk, enableIpx;
        std::optional<std::string> compression, decompression;
        std::optional<bool> encryption, decryption, vjCompression,
            vjDecompression;
        struct Link {
            std::uint32_t index = 0;
            std::optional<bool> enabled, protoComp, acfComp;
            std::optional<std::uint32_t> mru, latency, bandwidth;
            bool operator==(const Link&) const = default;
        };
        std::vector<Link> links;
        bool operator==(const PppDesired&) const = default;
    } ppp;
    bool hasPptpgre = false;
    struct PptpgreSession {
        std::uint32_t cid = 0;
        std::optional<bool> enabled, delayedAck, alwaysAck, windowing;
        std::optional<std::uint32_t> peerCid, recvWin, peerPpd;
        bool operator==(const PptpgreSession&) const = default;
    };
    std::vector<PptpgreSession> pptpgreSessions;
    bool hasL2tp = false;
    std::optional<bool> l2tpEnabled, l2tpMatchId;
    std::optional<std::uint32_t> l2tpTunnelId, l2tpPeerId, l2tpPeerWin;
    std::optional<std::uint32_t> l2tpRexmitMax, l2tpRexmitMaxTo;
    struct L2tpSession {
        std::uint32_t sessionId = 0;
        std::optional<std::uint32_t> peerId;
        std::optional<bool> controlDseq, enableDseq, includeLength;
        bool operator==(const L2tpSession&) const = default;
    };
    std::vector<L2tpSession> l2tpSessions;
    bool hasCisco = false;
    std::optional<std::string> ciscoAddress, ciscoNetmask;
    bool hasEtf = false;
    std::vector<kernel::NetgraphEtfFilter> etfFilters;
    bool hasHub = false;
    std::optional<bool> hubPersistent;
    std::optional<kernel::NetgraphL2tpSeqConfig> l2tpInitialSeq;
    bool hasAtm = false;
    std::vector<kernel::NetgraphAtmCpcsConfig> atmCpcs;
    bool hasPipe = false;
    struct PipeDesired {
        std::optional<std::uint64_t> bandwidth, delayUsec;
        std::optional<std::uint32_t> headerOffset, overhead;
        struct Hook {
            std::optional<std::uint64_t> bandwidth, ber;
            std::optional<std::uint32_t> qinLimit, qoutLimit, duplicate,
                drr;
            std::optional<bool> fifo, wfq, droptail, drophead;
            bool operator==(const Hook&) const = default;
        };
        Hook downstream, upstream;
        bool operator==(const PipeDesired&) const = default;
    } pipe;
    bool hasTcpmss = false;
    std::vector<kernel::NetgraphTcpmssConfig> tcpmssHooks;
    // PPP bypass-daemon session: the full desired field set pushed
    // to the daemon (secret resolved, in memory only -- never
    // logged or reported), plus the socket it goes to. Equality is
    // the change test for re-pushing.
    struct PppSessionDesired {
        std::string socketPath;
        std::vector<kernel::PppDaemonField> fields;
        bool operator==(const PppSessionDesired&) const = default;
    };
    std::optional<PppSessionDesired> pppSession;

    /// The ksocket hook name derived from family/type/protocol.
    std::optional<std::string> ksocketHook() const
    {
        if (!ksocketFamily || !ksocketType || !ksocketProtocol)
            return std::nullopt;
        return std::to_string(*ksocketFamily) + "/"
            + std::to_string(*ksocketType) + "/"
            + std::to_string(*ksocketProtocol);
    }
};

struct DesiredConnection {
    std::string node;
    std::string hook;
    std::string peerNode;
    std::string peerHook;

    auto operator<=>(const DesiredConnection&) const = default;
    DesiredConnection reversed() const
    {
        return { peerNode, peerHook, node, hook };
    }
    std::string describe() const
    {
        return node + ":" + hook + " <-> " + peerNode + ":" + peerHook;
    }
};

struct DesiredGraph {
    std::map<std::string, DesiredNode> nodes;
    std::vector<DesiredConnection> connections;
};

/// Every stelleri-netgraph:netgraph container in the tree: the
/// top-level one plus any schema-mounted under a network instance
/// (vrf-root/vsi-root/vv-root, the mount points core registers).
/// Same traversal shape the interfaces plugin uses for mounted
/// ietf-interfaces. Containers are returned, not created: config
/// that is not there is not invented.
std::vector<libyang::DataNode> netgraphContainers(
    const std::optional<libyang::DataNode>& root)
{
    std::vector<libyang::DataNode> result;
    if (auto container = yang::subtree(root, kRootPath))
        result.push_back(*container);
    if (auto instances = yang::subtree(root,
            "/ietf-network-instance:network-instances")) {
        for (auto instance : yang::children(*instances, "network-instance",
                 "ietf-network-instance")) {
            for (const char* rootName : { "vrf-root", "vsi-root", "vv-root" }) {
                auto mount = yang::child(instance, rootName,
                    "ietf-network-instance");
                if (!mount)
                    continue;
                if (auto mounted = yang::child(*mount, "netgraph", kModule))
                    result.push_back(*mounted);
            }
        }
    }
    return result;
}

/// ietf-keystore symmetric-key cleartext material by name, for
/// resolving PPP session password references (same reading the
/// wireless plugin does). Hidden/encrypted/non-octet keys do not
/// resolve; the reference then fails naming itself.
std::map<std::string, std::string> keystoreSecrets(
    const std::optional<libyang::DataNode>& root)
{
    std::map<std::string, std::string> secrets;
    auto keystore = yang::subtree(root, "/ietf-keystore:keystore");
    if (!keystore)
        return secrets;
    auto symmetric = yang::child(*keystore, "symmetric-keys",
        "ietf-keystore");
    if (!symmetric)
        return secrets;
    for (auto key : yang::children(*symmetric, "symmetric-key",
             "ietf-keystore")) {
        auto name = yang::value(key, "name", "ietf-keystore");
        auto cleartext = yang::value(key, "cleartext-symmetric-key");
        auto format = yang::value(key, "key-format");
        if (!name || !cleartext || !format
            || yang::identitySuffix(*format)
                != "octet-string-key-format")
            continue;
        if (auto decoded = kernel::base64Decode(*cleartext))
            secrets[*name] = std::string(decoded->begin(), decoded->end());
    }
    return secrets;
}


/// ppp/session leaves -> the STELLERI-PPP/1 field set. Field keys
/// are the protocol contract with the daemon (see kernel
/// Netgraph.hpp); defaults from the YANG are sent explicitly so
/// the daemon never has to guess stelleri's defaults.
Result<DesiredNode::PppSessionDesired> parsePppSession(
    const DesiredNode& node, const libyang::DataNode& sessionNode,
    const std::map<std::string, std::string>& secrets)
{
    DesiredNode::PppSessionDesired desired;
    desired.socketPath = yang::value(sessionNode, "daemon-socket", kModule)
                             .value_or("/var/run/stelleri-ppp/control.sock");
    auto& fields = desired.fields;
    const auto add = [&fields](std::string key, std::string value) {
        fields.push_back({ std::move(key), std::move(value) });
    };
    const auto addBool = [&add](const char* key,
                             std::optional<bool> value, bool fallback) {
        add(key, value.value_or(fallback) ? "true" : "false");
    };
    const auto addOptBool = [&add](const char* key,
                                std::optional<bool> value) {
        if (value)
            add(key, *value ? "true" : "false");
    };
    const auto addOptText = [&add](const char* key,
                                std::optional<std::string> value) {
        if (value)
            add(key, *value);
    };
    const auto addOptNum = [&add](const char* key,
                               std::optional<std::uint32_t> value) {
        if (value)
            add(key, std::to_string(*value));
    };

    add("node", node.name);
    if (node.interfaceName)
        add("interface", *node.interfaceName);
    addBool("enabled", yang::boolean(sessionNode, "enabled", kModule),
        true);
    addOptText("bypass_node",
        yang::value(sessionNode, "bypass-node", kModule));
    const std::string role = yang::value(sessionNode, "role", kModule)
                                 .value_or("client");
    add("role", role);
    addOptBool("passive", yang::boolean(sessionNode, "passive", kModule));
    addOptNum("restart_timer",
        yang::u32(sessionNode, "restart-timer", kModule));
    addOptNum("max_configure",
        yang::u32(sessionNode, "max-configure", kModule));
    addOptNum("max_terminate",
        yang::u32(sessionNode, "max-terminate", kModule));
    addOptNum("max_failure",
        yang::u32(sessionNode, "max-failure", kModule));

    if (auto lcp = yang::child(sessionNode, "lcp", kModule)) {
        addOptNum("lcp_mru", yang::u32(*lcp, "mru", kModule));
        addBool("lcp_magic_number",
            yang::boolean(*lcp, "magic-number", kModule), true);
        addOptBool("lcp_pfc",
            yang::boolean(*lcp, "protocol-field-compression", kModule));
        addOptBool("lcp_acfc", yang::boolean(*lcp,
                                   "address-control-field-compression",
                                   kModule));
        addOptNum("lcp_accm",
            yang::u32(*lcp, "async-control-character-map", kModule));
    }

    std::string authProtocol = "none";
    bool requirePeer = false;
    if (auto auth = yang::child(sessionNode, "auth", kModule)) {
        authProtocol = yang::value(*auth, "protocol", kModule)
                           .value_or("none");
        requirePeer = yang::boolean(*auth, "require-peer", kModule)
                          .value_or(false);
        add("auth_protocol", authProtocol);
        add("auth_require_peer", requirePeer ? "true" : "false");
        addOptText("auth_local_name",
            yang::value(*auth, "local-name", kModule));
        addOptText("auth_peer_name",
            yang::value(*auth, "peer-name", kModule));
        std::optional<std::string> secret =
            yang::value(*auth, "password", kModule);
        if (auto ref = yang::value(*auth, "password-keystore-ref",
                kModule)) {
            auto found = secrets.find(*ref);
            if (found == secrets.end())
                return fail("netgraph ppp node '" + node.name
                    + "': password-keystore-ref '" + *ref
                    + "' does not resolve to a cleartext octet-string "
                      "symmetric key in ietf-keystore");
            secret = found->second;
        }
        if (secret)
            add("auth_secret", *secret);
        if (authProtocol != "none" && authProtocol != "eap" && !secret
            && (role == "client" || requirePeer))
            return fail("netgraph ppp node '" + node.name
                + "': auth protocol " + authProtocol
                + " needs password or password-keystore-ref");
    } else {
        add("auth_protocol", "none");
        add("auth_require_peer", "false");
    }

    if (auto ipcp = yang::child(sessionNode, "ipcp", kModule)) {
        addBool("ipcp_enabled",
            yang::boolean(*ipcp, "enabled", kModule), true);
        addOptText("ipcp_local_address",
            yang::value(*ipcp, "local-address", kModule));
        addOptText("ipcp_peer_address",
            yang::value(*ipcp, "peer-address", kModule));
        addBool("ipcp_accept_local",
            yang::boolean(*ipcp, "accept-local", kModule), true);
        addBool("ipcp_accept_peer",
            yang::boolean(*ipcp, "accept-peer", kModule), true);
        addOptText("ipcp_primary_dns",
            yang::value(*ipcp, "primary-dns", kModule));
        addOptText("ipcp_secondary_dns",
            yang::value(*ipcp, "secondary-dns", kModule));
        addBool("ipcp_request_dns",
            yang::boolean(*ipcp, "request-dns", kModule), false);
    } else {
        add("ipcp_enabled", "true");
    }

    if (auto ipv6cp = yang::child(sessionNode, "ipv6cp", kModule)) {
        addBool("ipv6cp_enabled",
            yang::boolean(*ipv6cp, "enabled", kModule), true);
        addOptText("ipv6cp_local_interface_id",
            yang::value(*ipv6cp, "local-interface-id", kModule));
        addOptText("ipv6cp_peer_interface_id",
            yang::value(*ipv6cp, "peer-interface-id", kModule));
        addBool("ipv6cp_accept_peer",
            yang::boolean(*ipv6cp, "accept-peer", kModule), true);
    } else {
        add("ipv6cp_enabled", "true");
    }

    if (auto ccp = yang::child(sessionNode, "ccp", kModule)) {
        addBool("ccp_enabled", yang::boolean(*ccp, "enabled", kModule),
            false);
        std::string protocols;
        for (const auto& protocol :
             yang::values(*ccp, "protocol", kModule)) {
            if (!protocols.empty())
                protocols += ",";
            protocols += protocol;
        }
        if (!protocols.empty())
            add("ccp_protocols", protocols);
        addBool("ccp_required",
            yang::boolean(*ccp, "required", kModule), false);
    } else {
        add("ccp_enabled", "false");
    }

    if (auto multilink = yang::child(sessionNode, "multilink",
            kModule)) {
        addBool("multilink_enabled",
            yang::boolean(*multilink, "enabled", kModule), false);
        addOptNum("multilink_endpoint_class",
            yang::u32(*multilink, "endpoint-discriminator-class",
                kModule));
        addOptText("multilink_endpoint_discriminator",
            yang::value(*multilink, "endpoint-discriminator", kModule));
        addOptText("multilink_bundle_name",
            yang::value(*multilink, "bundle-name", kModule));
        addOptNum("multilink_min_links",
            yang::u32(*multilink, "min-links", kModule));
        addOptNum("multilink_max_links",
            yang::u32(*multilink, "max-links", kModule));
    } else {
        add("multilink_enabled", "false");
    }
    return desired;
}

Result<DesiredGraph> parseGraph(const std::optional<libyang::DataNode>& root)
{
    DesiredGraph graph;
    // Kernel node names and hooks are global, so top-level and
    // mounted entries merge into one desired graph; a name or hook
    // endpoint configured twice (e.g. in two mounts) is an error,
    // never a silent fight over one kernel node.
    std::set<std::pair<std::string, std::string>> endpoints;
    const auto secrets = keystoreSecrets(root);
    for (auto container : netgraphContainers(root)) {
    for (auto entry : yang::children(container, "node", kModule)) {
        DesiredNode node;
        node.name = yang::value(entry, "name", kModule).value_or("");
        node.type = yang::value(entry, "type", kModule).value_or("");
        node.managed = yang::boolean(entry, "managed", kModule).value_or(true);
        node.manageHooks = yang::boolean(entry, "manage-hooks", kModule)
                               .value_or(node.managed);
        node.interfaceName = yang::value(entry, "interface", kModule);
        if (auto ether = yang::child(entry, "ether", kModule)) {
            node.hasEther = true;
            node.etherPromiscuous = yang::boolean(*ether, "promiscuous", kModule);
            node.etherAutoSource = yang::boolean(*ether, "auto-source", kModule);
            node.etherAddress = yang::value(*ether, "ethernet-address", kModule);
            node.etherMulticast = yang::values(*ether, "multicast-address",
                kModule);
        }
        if (auto iface = yang::child(entry, "iface", kModule)) {
            node.hasIface = true;
            node.ifacePointToPoint = yang::boolean(*iface, "point-to-point",
                kModule);
        }
        if (auto bridge = yang::child(entry, "bridge", kModule)) {
            node.hasBridge = true;
            node.bridgeDebugLevel = yang::u32(*bridge, "debug-level", kModule);
            node.bridgeLoopTimeout = yang::u32(*bridge, "loop-timeout", kModule);
            node.bridgeMaxStaleness = yang::u32(*bridge, "max-staleness",
                kModule);
            node.bridgeMinStableAge = yang::u32(*bridge, "min-stable-age",
                kModule);
            node.bridgePersistent = yang::boolean(*bridge, "persistent",
                kModule);
        }
        if (auto vlan = yang::child(entry, "vlan", kModule)) {
            node.hasVlan = true;
            node.vlanEncapFromFilter = yang::boolean(*vlan, "encap-from-filter",
                kModule);
            node.vlanEncapFromNomatch = yang::boolean(*vlan,
                "encap-from-nomatch", kModule);
            for (auto filter : yang::children(*vlan, "filter", kModule)) {
                node.vlanFilters.push_back(
                    { yang::value(filter, "hook", kModule).value_or(""),
                        static_cast<std::uint16_t>(
                            yang::u32(filter, "vid", kModule).value_or(0)),
                        static_cast<std::uint8_t>(
                            yang::u32(filter, "pcp", kModule).value_or(0)),
                        static_cast<std::uint8_t>(
                            yang::u32(filter, "cfi", kModule).value_or(0)) });
            }
        }
        if (auto pppoe = yang::child(entry, "pppoe", kModule)) {
            node.hasPppoe = true;
            node.pppoeMode = yang::value(*pppoe, "mode", kModule);
            node.pppoeAddress = yang::value(*pppoe, "ethernet-address",
                kModule);
            for (auto session : yang::children(*pppoe, "session", kModule)) {
                node.pppoeSessions.push_back(
                    { yang::value(session, "hook", kModule).value_or(""),
                        yang::value(session, "role", kModule).value_or(""),
                        yang::value(session, "service-name", kModule) });
            }
        }
        if (auto socket = yang::child(entry, "socket", kModule)) {
            node.hasSocket = true;
            node.socketLinger = yang::boolean(*socket, "linger", kModule);
        }
        if (auto ksocket = yang::child(entry, "ksocket", kModule)) {
            node.hasKsocket = true;
            node.ksocketFamily = yang::u32(*ksocket, "family", kModule);
            node.ksocketType = yang::u32(*ksocket, "socket-type", kModule);
            node.ksocketProtocol = yang::u32(*ksocket, "protocol", kModule);
            node.ksocketBindAddress = yang::value(*ksocket, "bind-address",
                kModule);
            node.ksocketBindPort = yang::u32(*ksocket, "bind-port", kModule);
            node.ksocketConnectAddress = yang::value(*ksocket,
                "connect-address", kModule);
            node.ksocketConnectPort = yang::u32(*ksocket, "connect-port",
                kModule);
            node.ksocketListenBacklog = yang::u32(*ksocket, "listen-backlog",
                kModule);
        }
        if (auto bpf = yang::child(entry, "bpf", kModule)) {
            node.hasBpf = true;
            for (auto program : yang::children(*bpf, "program", kModule)) {
                kernel::NetgraphBpfProgram parsed;
                parsed.hook = yang::value(program, "hook", kModule).value_or("");
                parsed.matchHook = yang::value(program, "match-hook", kModule)
                                       .value_or("");
                parsed.notMatchHook = yang::value(program, "not-match-hook",
                                          kModule)
                                          .value_or("");
                std::vector<std::pair<std::uint32_t,
                    kernel::NetgraphBpfInstruction>>
                    instructions;
                for (auto insn : yang::children(program, "instruction",
                         kModule)) {
                    instructions.emplace_back(
                        yang::u32(insn, "index", kModule).value_or(0),
                        kernel::NetgraphBpfInstruction {
                            static_cast<std::uint16_t>(
                                yang::u32(insn, "code", kModule).value_or(0)),
                            static_cast<std::uint8_t>(
                                yang::u32(insn, "jt", kModule).value_or(0)),
                            static_cast<std::uint8_t>(
                                yang::u32(insn, "jf", kModule).value_or(0)),
                            yang::u32(insn, "k", kModule).value_or(0) });
                }
                std::sort(instructions.begin(), instructions.end(),
                    [](const auto& a, const auto& b) { return a.first < b.first; });
                for (auto& [index, instruction] : instructions) {
                    [[maybe_unused]] auto unused = index;
                    parsed.instructions.push_back(instruction);
                }
                node.bpfPrograms.push_back(std::move(parsed));
            }
        }
        if (auto one2many = yang::child(entry, "one2many", kModule)) {
            node.hasOne2many = true;
            node.one2manyXmit = yang::value(*one2many, "transmit-algorithm",
                kModule);
            node.one2manyFail = yang::value(*one2many, "failure-algorithm",
                kModule);
            for (const auto& link : yang::values(*one2many, "enabled-link",
                     kModule)) {
                try {
                    node.one2manyEnabledLinks.push_back(
                        static_cast<std::uint32_t>(std::stoul(link)));
                } catch (...) {
                }
            }
        }
        if (auto eiface = yang::child(entry, "eiface", kModule)) {
            node.hasEiface = true;
            node.eifaceAddress = yang::value(*eiface, "ethernet-address",
                kModule);
        }
        if (auto ppp = yang::child(entry, "ppp", kModule)) {
            node.hasPpp = true;
            auto& d = node.ppp;
            d.mrru = yang::u32(*ppp, "mrru", kModule);
            d.multilink = yang::boolean(*ppp, "multilink", kModule);
            d.recvShortSeq = yang::boolean(*ppp, "recv-short-seq", kModule);
            d.xmitShortSeq = yang::boolean(*ppp, "xmit-short-seq", kModule);
            d.roundRobin = yang::boolean(*ppp, "round-robin", kModule);
            d.enableIp = yang::boolean(*ppp, "enable-ip", kModule);
            d.enableIpv6 = yang::boolean(*ppp, "enable-ipv6", kModule);
            d.enableAtalk = yang::boolean(*ppp, "enable-atalk", kModule);
            d.enableIpx = yang::boolean(*ppp, "enable-ipx", kModule);
            d.compression = yang::value(*ppp, "compression", kModule);
            d.decompression = yang::value(*ppp, "decompression", kModule);
            d.encryption = yang::boolean(*ppp, "enable-encryption", kModule);
            d.decryption = yang::boolean(*ppp, "enable-decryption", kModule);
            d.vjCompression = yang::boolean(*ppp, "enable-vj-compression",
                kModule);
            d.vjDecompression = yang::boolean(*ppp, "enable-vj-decompression",
                kModule);
            for (auto link : yang::children(*ppp, "link", kModule)) {
                DesiredNode::PppDesired::Link parsed;
                parsed.index = yang::u32(link, "index", kModule).value_or(0);
                parsed.enabled = yang::boolean(link, "enabled", kModule);
                parsed.protoComp = yang::boolean(link, "protocol-compression",
                    kModule);
                parsed.acfComp = yang::boolean(link, "acf-compression",
                    kModule);
                parsed.mru = yang::u32(link, "mru", kModule);
                parsed.latency = yang::u32(link, "latency", kModule);
                parsed.bandwidth = yang::u32(link, "bandwidth", kModule);
                d.links.push_back(parsed);
            }
        }
        if (auto pptp = yang::child(entry, "pptpgre", kModule)) {
            node.hasPptpgre = true;
            for (auto session : yang::children(*pptp, "session", kModule)) {
                DesiredNode::PptpgreSession parsed;
                parsed.cid = yang::u32(session, "cid", kModule).value_or(0);
                parsed.enabled = yang::boolean(session, "enabled", kModule);
                parsed.delayedAck = yang::boolean(session, "delayed-ack",
                    kModule);
                parsed.alwaysAck = yang::boolean(session, "always-ack",
                    kModule);
                parsed.windowing = yang::boolean(session, "windowing",
                    kModule);
                parsed.peerCid = yang::u32(session, "peer-cid", kModule);
                parsed.recvWin = yang::u32(session, "recv-window", kModule);
                parsed.peerPpd = yang::u32(session, "peer-ppd", kModule);
                node.pptpgreSessions.push_back(parsed);
            }
        }
        if (auto l2tp = yang::child(entry, "l2tp", kModule)) {
            node.hasL2tp = true;
            node.l2tpEnabled = yang::boolean(*l2tp, "enabled", kModule);
            node.l2tpMatchId = yang::boolean(*l2tp, "match-id", kModule);
            node.l2tpTunnelId = yang::u32(*l2tp, "tunnel-id", kModule);
            node.l2tpPeerId = yang::u32(*l2tp, "peer-id", kModule);
            node.l2tpPeerWin = yang::u32(*l2tp, "peer-window", kModule);
            node.l2tpRexmitMax = yang::u32(*l2tp, "rexmit-max", kModule);
            node.l2tpRexmitMaxTo = yang::u32(*l2tp, "rexmit-max-timeout",
                kModule);
            for (auto session : yang::children(*l2tp, "session", kModule)) {
                DesiredNode::L2tpSession parsed;
                parsed.sessionId = yang::u32(session, "session-id", kModule)
                                       .value_or(0);
                parsed.peerId = yang::u32(session, "peer-id", kModule);
                parsed.controlDseq = yang::boolean(session, "control-dseq",
                    kModule);
                parsed.enableDseq = yang::boolean(session, "enable-dseq",
                    kModule);
                parsed.includeLength = yang::boolean(session,
                    "include-length", kModule);
                node.l2tpSessions.push_back(parsed);
            }
        }
        if (auto cisco = yang::child(entry, "cisco", kModule)) {
            node.hasCisco = true;
            node.ciscoAddress = yang::value(*cisco, "address", kModule);
            node.ciscoNetmask = yang::value(*cisco, "netmask", kModule);
        }
        if (auto etf = yang::child(entry, "etf", kModule)) {
            node.hasEtf = true;
            for (auto filter : yang::children(*etf, "filter", kModule)) {
                node.etfFilters.push_back(
                    { yang::value(filter, "hook", kModule).value_or(""),
                        static_cast<std::uint16_t>(
                            yang::u32(filter, "ethertype", kModule)
                                .value_or(0)) });
            }
        }
        if (auto hub = yang::child(entry, "hub", kModule)) {
            node.hasHub = true;
            node.hubPersistent = yang::boolean(*hub, "persistent", kModule);
        }
        if (auto l2tp = yang::child(entry, "l2tp", kModule)) {
            if (auto seq = yang::child(*l2tp, "initial-sequence",
                    kModule)) {
                kernel::NetgraphL2tpSeqConfig parsed;
                parsed.ns = static_cast<std::uint16_t>(
                    yang::u32(*seq, "ns", kModule).value_or(0));
                parsed.nr = static_cast<std::uint16_t>(
                    yang::u32(*seq, "nr", kModule).value_or(0));
                parsed.rack = static_cast<std::uint16_t>(
                    yang::u32(*seq, "rack", kModule).value_or(0));
                parsed.xack = static_cast<std::uint16_t>(
                    yang::u32(*seq, "xack", kModule).value_or(0));
                node.l2tpInitialSeq = parsed;
            }
        }
        if (auto atm = yang::child(entry, "atm", kModule)) {
            node.hasAtm = true;
            for (auto cpcs : yang::children(*atm, "cpcs", kModule)) {
                kernel::NetgraphAtmCpcsConfig parsed;
                parsed.hook = yang::value(cpcs, "hook", kModule)
                                  .value_or("");
                parsed.vpi = static_cast<std::uint16_t>(
                    yang::u32(cpcs, "vpi", kModule).value_or(0));
                parsed.vci = static_cast<std::uint16_t>(
                    yang::u32(cpcs, "vci", kModule).value_or(0));
                parsed.receiveMtu = static_cast<std::uint16_t>(
                    yang::u32(cpcs, "receive-mtu", kModule).value_or(0));
                parsed.transmitMtu = static_cast<std::uint16_t>(
                    yang::u32(cpcs, "transmit-mtu", kModule).value_or(0));
                parsed.aal = yang::value(cpcs, "aal", kModule).value_or("");
                parsed.traffic = yang::value(cpcs, "traffic", kModule)
                                     .value_or("");
                parsed.flags = yang::values(cpcs, "flags", kModule);
                parsed.params.pcr =
                    yang::u32(cpcs, "pcr", kModule).value_or(0);
                parsed.params.scr =
                    yang::u32(cpcs, "scr", kModule).value_or(0);
                parsed.params.mbs =
                    yang::u32(cpcs, "mbs", kModule).value_or(0);
                parsed.params.mcr =
                    yang::u32(cpcs, "mcr", kModule).value_or(0);
                parsed.params.icr =
                    yang::u32(cpcs, "icr", kModule).value_or(0);
                parsed.params.tbe =
                    yang::u32(cpcs, "tbe", kModule).value_or(0);
                parsed.params.nrm = static_cast<std::uint8_t>(
                    yang::u32(cpcs, "nrm", kModule).value_or(0));
                parsed.params.trm = static_cast<std::uint8_t>(
                    yang::u32(cpcs, "trm", kModule).value_or(0));
                parsed.params.cdf = static_cast<std::uint8_t>(
                    yang::u32(cpcs, "cdf", kModule).value_or(0));
                node.atmCpcs.push_back(std::move(parsed));
            }
        }
        if (auto pipe = yang::child(entry, "pipe", kModule)) {
            node.hasPipe = true;
            const auto u64 = [](const libyang::DataNode& parent,
                                 const char* leaf) {
                auto text = yang::value(parent, leaf, kModule);
                if (!text)
                    return std::optional<std::uint64_t> {};
                try {
                    return std::optional<std::uint64_t>(
                        std::stoull(*text));
                } catch (...) {
                    return std::optional<std::uint64_t> {};
                }
            };
            node.pipe.bandwidth = u64(*pipe, "bandwidth");
            node.pipe.delayUsec = u64(*pipe, "delay");
            node.pipe.headerOffset = yang::u32(*pipe, "header-offset",
                kModule);
            node.pipe.overhead = yang::u32(*pipe, "overhead", kModule);
            for (const auto& [container, hook] :
                 { std::pair { "downstream", &node.pipe.downstream },
                     std::pair { "upstream", &node.pipe.upstream } }) {
                auto childNode = yang::child(*pipe, container, kModule);
                if (!childNode)
                    continue;
                hook->bandwidth = u64(*childNode, "bandwidth");
                hook->ber = u64(*childNode, "ber");
                hook->qinLimit = yang::u32(*childNode, "qin-size-limit",
                    kModule);
                hook->qoutLimit = yang::u32(*childNode, "qout-size-limit",
                    kModule);
                hook->duplicate = yang::u32(*childNode, "duplicate",
                    kModule);
                hook->drr = yang::u32(*childNode, "drr", kModule);
                hook->fifo = yang::boolean(*childNode, "fifo", kModule);
                hook->wfq = yang::boolean(*childNode, "wfq", kModule);
                hook->droptail = yang::boolean(*childNode, "droptail",
                    kModule);
                hook->drophead = yang::boolean(*childNode, "drophead",
                    kModule);
            }
        }
        if (auto tcpmss = yang::child(entry, "tcpmss", kModule)) {
            node.hasTcpmss = true;
            for (auto hook : yang::children(*tcpmss, "hook", kModule)) {
                node.tcpmssHooks.push_back(
                    { yang::value(hook, "in-hook", kModule).value_or(""),
                        yang::value(hook, "out-hook", kModule)
                            .value_or(""),
                        static_cast<std::uint16_t>(
                            yang::u32(hook, "max-mss", kModule)
                                .value_or(0)) });
            }
        }
        if (auto ppp = yang::child(entry, "ppp", kModule)) {
            if (auto sessionNode = yang::child(*ppp, "session",
                    kModule)) {
                auto parsed = parsePppSession(node, *sessionNode,
                    secrets);
                if (!parsed)
                    return std::unexpected(parsed.error());
                node.pppSession = std::move(*parsed);
            }
        }
        const std::string nodeName = node.name;
        if (!graph.nodes.emplace(nodeName, std::move(node)).second)
            return fail("netgraph node '" + nodeName
                + "' is configured more than once (top-level and/or "
                  "schema-mounted); kernel node names are global");
    }
    for (auto entry : yang::children(container, "connection", kModule)) {
        DesiredConnection connection {
            yang::value(entry, "node", kModule).value_or(""),
            yang::value(entry, "hook", kModule).value_or(""),
            yang::value(entry, "peer-node", kModule).value_or(""),
            yang::value(entry, "peer-hook", kModule).value_or("") };
        for (const auto& endpoint : { std::pair { connection.node,
                                          connection.hook },
                 std::pair { connection.peerNode, connection.peerHook } }) {
            if (!endpoints.insert(endpoint).second)
                return fail("netgraph hook " + endpoint.first + ":"
                    + endpoint.second
                    + " is configured in more than one connection "
                      "(top-level and/or schema-mounted)");
        }
        graph.connections.push_back(std::move(connection));
    }
    }
    return graph;
}

// ---- Reconciliation --------------------------------------------------

struct Journal {
    std::vector<std::pair<std::string, std::function<Result<>()>>> inverses;

    void record(std::string what, std::function<Result<>()> inverse)
    {
        inverses.emplace_back(std::move(what), std::move(inverse));
    }

    /// Run inverses backwards; returns the rollback failures, if any.
    std::string rollback()
    {
        std::string failures;
        for (auto it = inverses.rbegin(); it != inverses.rend(); ++it) {
            if (auto result = it->second(); !result) {
                if (!failures.empty())
                    failures += "; ";
                failures += it->first + ": " + result.error().message;
            }
        }
        inverses.clear();
        return failures;
    }
};

std::string pppoeKernelMode(const std::string& yangMode)
{
    return yangMode == "three-com" ? "3Com" : yangMode;
}

std::string pppoeYangMode(const std::string& kernelMode)
{
    return kernelMode == "3Com" ? "three-com" : kernelMode;
}

bool sameKsocketParams(const DesiredNode& a, const DesiredNode& b)
{
    return a.ksocketFamily == b.ksocketFamily && a.ksocketType == b.ksocketType
        && a.ksocketProtocol == b.ksocketProtocol
        && a.ksocketBindAddress == b.ksocketBindAddress
        && a.ksocketBindPort == b.ksocketBindPort
        && a.ksocketConnectAddress == b.ksocketConnectAddress
        && a.ksocketConnectPort == b.ksocketConnectPort
        && a.ksocketListenBacklog == b.ksocketListenBacklog;
}

struct Reconciler {
    NetgraphSession& session;
    const DesiredGraph& desired;
    const DesiredGraph& running;
    std::map<std::string, NetgraphNodeInfo> kernel; // named nodes
    std::map<std::string, std::vector<kernel::NetgraphHookInfo>> kernelHooks;
    Journal journal;
    std::set<std::string> created; // nodes created by this apply
    std::function<Result<kernel::PppDaemonReply>(
        const std::string&, const std::string&,
        const std::vector<kernel::PppDaemonField>&)>
        pppDaemon;

    Result<> loadSnapshot()
    {
        auto nodes = session.listNodes();
        if (!nodes)
            return std::unexpected(nodes.error());
        for (const auto& node : *nodes) {
            if (!node.name.empty())
                kernel.emplace(node.name, node);
        }
        std::set<std::string> relevant;
        for (const auto& [name, node] : desired.nodes) {
            [[maybe_unused]] auto unused = node;
            relevant.insert(name);
        }
        for (const auto& [name, node] : running.nodes) {
            [[maybe_unused]] auto unused = node;
            relevant.insert(name);
        }
        for (const auto& connection : desired.connections) {
            relevant.insert(connection.node);
            relevant.insert(connection.peerNode);
        }
        for (const auto& name : relevant) {
            auto found = kernel.find(name);
            if (found == kernel.end())
                continue;
            auto hooks = session.listHooks(found->second);
            if (!hooks)
                return std::unexpected(hooks.error());
            kernelHooks.emplace(name, hooks->hooks);
        }
        return {};
    }

    const DesiredNode* runningNode(const std::string& name) const
    {
        auto found = running.nodes.find(name);
        return found == running.nodes.end() ? nullptr : &found->second;
    }

    /// Whether this apply (re)creates the node, so one-way
    /// parameters must be applied even when unchanged in config.
    bool fresh(const std::string& name) const
    {
        return created.contains(name);
    }

    Result<> validate()
    {
        std::set<std::pair<std::string, std::string>> usedHooks;
        std::set<DesiredConnection> seen;
        for (const auto& connection : desired.connections) {
            if (!kernel::validNetgraphName(connection.node)
                || !kernel::validNetgraphName(connection.peerNode)
                || !kernel::validNetgraphHook(connection.hook)
                || !kernel::validNetgraphHook(connection.peerHook))
                return fail("netgraph connection " + connection.describe()
                    + " has an invalid node or hook name");
            if (seen.contains(connection) || seen.contains(connection.reversed()))
                return fail("netgraph connection " + connection.describe()
                    + " is a duplicate (the reverse direction is the same edge)");
            seen.insert(connection);
            for (const auto& endpoint : { std::pair { connection.node,
                                              connection.hook },
                     std::pair { connection.peerNode, connection.peerHook } }) {
                if (!usedHooks.insert(endpoint).second)
                    return fail("netgraph hook " + endpoint.first + ":"
                        + endpoint.second + " is used by two connections");
                if (!desired.nodes.contains(endpoint.first)
                    && !kernel.contains(endpoint.first))
                    return fail("netgraph connection " + connection.describe()
                        + ": node '" + endpoint.first
                        + "' has no node entry and does not exist in the kernel");
            }
            // A ksocket's single hook is named by its socket
            // parameters; a connection using any other hook name can
            // never be made.
            for (const auto& endpoint : { std::pair { connection.node,
                                              connection.hook },
                     std::pair { connection.peerNode, connection.peerHook } }) {
                auto node = desired.nodes.find(endpoint.first);
                if (node == desired.nodes.end() || node->second.type != "ksocket")
                    continue;
                if (auto hook = node->second.ksocketHook();
                    hook && *hook != endpoint.second)
                    return fail("netgraph ksocket node '" + endpoint.first
                        + "' has the single hook '" + *hook
                        + "' (family/type/protocol), not '" + endpoint.second
                        + "'");
            }
        }
        for (const auto& [name, node] : desired.nodes) {
            if (!kernel::validNetgraphName(name)
                || !kernel::validNetgraphType(node.type))
                return fail("netgraph node '" + name + "' has an invalid name "
                    "or type '" + node.type + "'");
            auto existing = kernel.find(name);
            const DesiredNode* previous = runningNode(name);
            if (!node.managed) {
                if (existing == kernel.end())
                    return fail("netgraph node '" + name + "' is unmanaged but "
                        "does not exist in the kernel; unmanaged nodes are "
                        "never created");
                if (existing->second.type != node.type)
                    return fail("netgraph node '" + name + "' is unmanaged and "
                        "its kernel type is '" + existing->second.type
                        + "', not '" + node.type + "'");
                // etf filters cannot be deleted and hub persistent
                // cannot be unset; on an unmanaged node there is no
                // recreate escape, so refuse rather than claim it.
                if (previous && node.type == "etf") {
                    for (const auto& filter : previous->etfFilters) {
                        if (std::find(node.etfFilters.begin(),
                                node.etfFilters.end(), filter)
                            == node.etfFilters.end())
                            return fail("netgraph etf node '" + name
                                + "': removing/changing a filter needs "
                                  "node recreation (the kernel has no "
                                  "delete), but the node is unmanaged");
                    }
                }
                if (previous && node.type == "hub" && previous->hubPersistent
                    && *previous->hubPersistent && node.hubPersistent
                    && !*node.hubPersistent)
                    return fail("netgraph hub node '" + name
                        + "': persistent cannot be unset on a live "
                          "unmanaged node (no kernel unset operation)");
                continue;
            }
            if (!kernel::netgraphCreatable(node.type)
                && existing == kernel.end())
                return fail("netgraph node '" + name + "' of type '" + node.type
                    + "' cannot be created on demand (ether/atm nodes are "
                      "created by the kernel per interface, socket nodes by "
                      "the process holding the socket); set managed false "
                      "and name an existing node");
            if (existing != kernel.end() && existing->second.type != node.type
                && !(previous && previous->managed
                    && previous->type == existing->second.type))
                return fail("netgraph node name '" + name
                    + "' is taken by an existing '" + existing->second.type
                    + "' node that stelleri does not manage; refusing to "
                      "shut it down to make a '" + node.type + "' node");
            if (node.type == "ksocket" && existing == kernel.end()
                && !node.ksocketHook())
                return fail("netgraph ksocket node '" + name
                    + "' to be created needs family, socket-type and "
                      "protocol: they name its single hook");
        }
        // Session/typed-parameter validation that needs the whole
        // desired graph (hook wiring, previous entries).
        for (const auto& [name, node] : desired.nodes) {
            const DesiredNode* previous = runningNode(name);
            if (node.pppSession) {
                // The daemon negotiates over the bypass hook; with
                // manage-hooks on, an unmodeled bypass connection
                // would be disconnected as undesired, so the graph
                // must state it.
                if (!desiredHookConnected(name, "bypass"))
                    return fail("netgraph ppp node '" + name
                        + "' has a session but no connection on its "
                          "bypass hook; connect bypass to the daemon's "
                          "socket node (unmanaged) so negotiation has "
                          "a path");
                const auto field = [&](const char* key) {
                    for (const auto& entry : node.pppSession->fields)
                        if (entry.key == key)
                            return entry.value;
                    return std::string {};
                };
                const auto minLinks = field("multilink_min_links");
                const auto maxLinks = field("multilink_max_links");
                if (!minLinks.empty() && !maxLinks.empty()
                    && std::stoul(minLinks) > std::stoul(maxLinks))
                    return fail("netgraph ppp node '" + name
                        + "': multilink min-links exceeds max-links");
                if (field("ccp_required") == "true"
                    && field("ccp_enabled") != "true")
                    return fail("netgraph ppp node '" + name
                        + "': ccp required needs ccp enabled");
            }
            std::set<std::pair<std::uint16_t, std::uint16_t>> vccs;
            for (const auto& cpcs : node.atmCpcs) {
                if (!vccs.emplace(cpcs.vpi, cpcs.vci).second)
                    return fail("netgraph atm node '" + name
                        + "': duplicate cpcs vpi/vci "
                        + std::to_string(cpcs.vpi) + "/"
                        + std::to_string(cpcs.vci));
                if (!desiredHookConnected(name, cpcs.hook))
                    return fail("netgraph atm node '" + name
                        + "': cpcs hook '" + cpcs.hook
                        + "' is not connected; CPCS init needs the "
                          "dynamic hook to exist");
            }
            for (const auto& hook : node.tcpmssHooks) {
                if (hook.inHook == hook.outHook)
                    return fail("netgraph tcpmss node '" + name
                        + "': in-hook and out-hook are the same hook '"
                        + hook.inHook + "'");
                if (!desiredHookConnected(name, hook.inHook)
                    || !desiredHookConnected(name, hook.outHook))
                    return fail("netgraph tcpmss node '" + name
                        + "': hooks '" + hook.inHook + "'/'" + hook.outHook
                        + "' must both be connected before config");
            }
            if (node.l2tpInitialSeq
                && (node.l2tpInitialSeq->xack != node.l2tpInitialSeq->nr
                    || node.l2tpInitialSeq->ns
                        != node.l2tpInitialSeq->rack))
                return fail("netgraph l2tp node '" + name
                    + "': initial-sequence needs xack = nr and "
                      "ns = rack (ng_l2tp(4))");
            if (!previous)
                continue;
            // Session removal with the hook kept: pppoe/tcpmss
            // have no kernel delete/disable, so refuse instead of
            // claiming removal. pptpgre/l2tp are disabled in
            // removeKernelSessions() and may keep their hook.
            for (const auto& entry : previous->pppoeSessions) {
                const bool kept = std::any_of(node.pppoeSessions.begin(),
                    node.pppoeSessions.end(),
                    [&](const DesiredNode::Session& candidate) {
                        return candidate.hook == entry.hook;
                    });
                if (!kept && desiredHookConnected(name, entry.hook))
                    return fail("netgraph pppoe node '" + name
                        + "': removing session hook '" + entry.hook
                        + "' while keeping its connection cannot end "
                          "the kernel session; remove the connection "
                          "too");
            }
            for (const auto& entry : previous->tcpmssHooks) {
                const bool kept = std::any_of(node.tcpmssHooks.begin(),
                    node.tcpmssHooks.end(),
                    [&](const kernel::NetgraphTcpmssConfig& candidate) {
                        return candidate.inHook == entry.inHook;
                    });
                if (!kept && desiredHookConnected(name, entry.inHook)
                    && desiredHookConnected(name, entry.outHook))
                    return fail("netgraph tcpmss node '" + name
                        + "': removing hook '" + entry.inHook
                        + "' config while both hooks stay connected "
                          "cannot unconfigure it in the kernel; "
                          "disconnect a hook or recreate the node");
            }
        }
        return {};
    }


    bool desiredHookConnected(const std::string& name,
        const std::string& hook) const
    {
        for (const auto& connection : desired.connections) {
            if ((connection.node == name && connection.hook == hook)
                || (connection.peerNode == name
                    && connection.peerHook == hook))
                return true;
        }
        return false;
    }

    Result<kernel::PppDaemonReply> daemonRequest(
        const DesiredNode::PppSessionDesired& sessionDesired,
        const std::string& verb)
    {
        if (!pppDaemon)
            return fail("netgraph ppp session: no daemon backend");
        return pppDaemon(sessionDesired.socketPath, verb,
            sessionDesired.fields);
    }

    /// DELETE sessions that were running but are gone (node or
    /// session removed, or the daemon socket moved) before any
    /// hook disconnect or node shutdown, so the daemon tears
    /// negotiation down while the bypass hook still exists.
    /// Rollback re-UPSERTs the previous session.
    Result<> deleteRemovedPppSessions()
    {
        for (const auto& [name, previous] : running.nodes) {
            if (!previous.pppSession)
                continue;
            auto desiredNode = desired.nodes.find(name);
            const bool kept = desiredNode != desired.nodes.end()
                && desiredNode->second.pppSession
                && desiredNode->second.pppSession->socketPath
                    == previous.pppSession->socketPath;
            if (kept)
                continue;
            journal.record("restore ppp session on '" + name + "'",
                [this, old = *previous.pppSession] {
                    auto reply = daemonRequest(old, "UPSERT");
                    if (!reply)
                        return Result<>(std::unexpected(reply.error()));
                    return Result<>();
                });
            if (auto reply = daemonRequest(*previous.pppSession,
                    "DELETE");
                !reply)
                return std::unexpected(reply.error());
        }
        return {};
    }

    /// UPSERT new/changed sessions after the graph is wired: the
    /// daemon needs the bypass hook connected before it can
    /// negotiate. An absent daemon socket fails the commit here
    /// and the journal rolls the graph back; negotiation itself
    /// is asynchronous and reported in session state.
    Result<> applyPppSessions()
    {
        for (const auto& [name, node] : desired.nodes) {
            if (!node.pppSession)
                continue;
            const DesiredNode* previous = runningNode(name);
            const bool unchanged = previous && previous->pppSession
                && *previous->pppSession == *node.pppSession
                && !fresh(name);
            if (unchanged)
                continue;
            if (previous && previous->pppSession
                && previous->pppSession->socketPath
                    == node.pppSession->socketPath) {
                journal.record("restore ppp session on '" + name + "'",
                    [this, old = *previous->pppSession] {
                        auto reply = daemonRequest(old, "UPSERT");
                        if (!reply)
                            return Result<>(
                                std::unexpected(reply.error()));
                        return Result<>();
                    });
            } else {
                journal.record("delete ppp session on '" + name + "'",
                    [this, current = *node.pppSession] {
                        auto reply = daemonRequest(current, "DELETE");
                        if (!reply)
                            return Result<>(
                                std::unexpected(reply.error()));
                        return Result<>();
                    });
            }
            if (auto reply = daemonRequest(*node.pppSession, "UPSERT");
                !reply)
                return std::unexpected(reply.error());
        }
        return {};
    }

    /// Kernel session entries removed from a node that stays:
    /// pptpgre/l2tp sessions are disabled/zeroed before their
    /// hook disconnects (there is no kernel delete), ATM CPCS
    /// entries are terminated. PPPoE/tcpmss removal with the hook
    /// kept was refused in validate(); with the hook removed,
    /// disconnect is the kernel removal.
    Result<> removeKernelSessions()
    {
        for (const auto& [name, previous] : running.nodes) {
            auto desiredNode = desired.nodes.find(name);
            if (desiredNode == desired.nodes.end())
                continue; // node removal: shutdown/disconnect owns it
            const DesiredNode& node = desiredNode->second;
            if (!kernel.contains(name) || fresh(name))
                continue;
            for (const auto& entry : previous.pptpgreSessions) {
                const bool kept = std::any_of(node.pptpgreSessions.begin(),
                    node.pptpgreSessions.end(),
                    [&](const DesiredNode::PptpgreSession& candidate) {
                        return candidate.cid == entry.cid;
                    });
                if (kept)
                    continue;
                auto current = session.pptpgreGetConfig(name,
                    static_cast<std::uint16_t>(entry.cid));
                if (!current)
                    continue; // no kernel session to disable
                kernel::NetgraphPptpgreConfig disabled = *current;
                disabled.enabled = false;
                if (disabled == *current)
                    continue;
                journal.record("restore pptpgre session "
                        + std::to_string(entry.cid) + " on '" + name + "'",
                    [this, name, old = *current] {
                        return session.pptpgreSetConfig(name, old);
                    });
                if (auto result = session.pptpgreSetConfig(name, disabled);
                    !result)
                    return result;
            }
            for (const auto& entry : previous.l2tpSessions) {
                const bool kept = std::any_of(node.l2tpSessions.begin(),
                    node.l2tpSessions.end(),
                    [&](const DesiredNode::L2tpSession& candidate) {
                        return candidate.sessionId == entry.sessionId;
                    });
                if (kept)
                    continue;
                auto current = session.l2tpGetSessionConfig(name,
                    static_cast<std::uint16_t>(entry.sessionId));
                if (!current)
                    continue;
                kernel::NetgraphL2tpSessionConfig zeroed = *current;
                zeroed.peerId = 0;
                zeroed.controlDseq = false;
                zeroed.enableDseq = false;
                zeroed.includeLength = false;
                if (zeroed == *current)
                    continue;
                journal.record("restore l2tp session "
                        + std::to_string(entry.sessionId) + " on '" + name
                        + "'",
                    [this, name, old = *current] {
                        return session.l2tpSetSessionConfig(name, old);
                    });
                if (auto result = session.l2tpSetSessionConfig(name,
                        zeroed);
                    !result)
                    return result;
            }
            for (const auto& entry : previous.atmCpcs) {
                const bool kept = std::any_of(node.atmCpcs.begin(),
                    node.atmCpcs.end(),
                    [&](const kernel::NetgraphAtmCpcsConfig& candidate) {
                        return candidate.hook == entry.hook;
                    });
                if (kept)
                    continue; // changed entries term+init post-connect
                journal.record("restore atm cpcs on '" + name + ":"
                        + entry.hook + "'",
                    [this, name, old = entry] {
                        return session.atmCpcsInit(name, old);
                    });
                if (auto result = session.atmCpcsTerm(name, entry.hook);
                    !result)
                    return result;
            }
        }
        return {};
    }

    /// Inverse of shutting `name` down: recreate it as the running
    /// configuration had it and reconnect its snapshot edges to
    /// named peers.
    std::function<Result<>()> recreateInverse(const std::string& name)
    {
        const DesiredNode* previous = runningNode(name);
        std::vector<DesiredConnection> edges;
        auto hooks = kernelHooks.find(name);
        if (hooks != kernelHooks.end()) {
            for (const auto& hook : hooks->second) {
                if (!hook.peer.name.empty())
                    edges.push_back({ name, hook.hook, hook.peer.name,
                        hook.peerHook });
            }
        }
        return [this, name, previous, edges]() -> Result<> {
            if (!previous)
                return fail("no previous configuration to recreate '" + name
                    + "' from");
            auto creationHook = kernel::netgraphCreationHook(previous->type);
            if (previous->type == "ksocket")
                creationHook = previous->ksocketHook();
            if (!creationHook && !edges.empty())
                creationHook = edges.front().hook;
            if (!creationHook)
                return fail("cannot recreate netgraph node '" + name
                    + "': no known creation hook for type '" + previous->type
                    + "'");
            if (auto result = session.createNode(name, previous->type,
                    *creationHook);
                !result)
                return result;
            created.insert(name);
            if (auto result = applyTyped(*previous, false); !result)
                return result;
            for (const auto& edge : edges) {
                if (auto result = session.connect(edge.node, edge.hook,
                        edge.peerNode, edge.peerHook);
                    !result)
                    return result;
            }
            if (auto result = applyVlanFilters(*previous, false); !result)
                return result;
            if (auto result = applyBpf(*previous); !result)
                return result;
            if (auto result = applyPppoeSessions(*previous); !result)
                return result;
            if (auto result = applyPostConnect(*previous, false); !result)
                return result;
            if (previous->pppSession) {
                auto reply = daemonRequest(*previous->pppSession,
                    "UPSERT");
                if (!reply)
                    return std::unexpected(reply.error());
            }
            return {};

        };
    }

    Result<> shutdownManaged(const std::string& name, const char* why)
    {
        if (!kernel.contains(name))
            return {};
        journal.record(std::string("recreate netgraph node '") + name + "' ("
                + why + ")",
            recreateInverse(name));
        if (auto result = session.shutdownNode(name); !result)
            return result;
        kernel.erase(name);
        kernelHooks.erase(name);
        return {};
    }

    Result<> shutdownRemovedAndReplaced()
    {
        for (const auto& [name, previous] : running.nodes) {
            if (!previous.managed)
                continue;
            auto desiredNode = desired.nodes.find(name);
            if (desiredNode == desired.nodes.end())
                if (auto result = shutdownManaged(name, "removed"); !result)
                    return result;
        }
        for (const auto& [name, node] : desired.nodes) {
            if (!node.managed)
                continue;
            auto existing = kernel.find(name);
            if (existing == kernel.end())
                continue;
            const DesiredNode* previous = runningNode(name);
            const bool typeChanged = existing->second.type != node.type;
            const bool ksocketChanged = node.type == "ksocket" && previous
                && previous->managed && !sameKsocketParams(node, *previous);
            bool etfChanged = false;
            if (node.type == "etf" && previous && previous->managed) {
                for (const auto& filter : previous->etfFilters)
                    if (std::find(node.etfFilters.begin(),
                            node.etfFilters.end(), filter)
                        == node.etfFilters.end())
                        etfChanged = true;
            }
            const bool hubChanged = node.type == "hub" && previous
                && previous->managed && previous->hubPersistent
                && *previous->hubPersistent && node.hubPersistent
                && !*node.hubPersistent;
            if (typeChanged || ksocketChanged || etfChanged || hubChanged) {
                if (auto result = shutdownManaged(name,
                        typeChanged ? "type changed"
                            : ksocketChanged ? "ksocket parameters changed"
                            : etfChanged ? "etf filter removed/changed"
                                         : "hub persistent cleared");
                    !result)
                    return result;
            }
        }
        return {};
    }

    std::string creationHookFor(const DesiredNode& node)
    {
        if (node.type == "ksocket") {
            if (auto hook = node.ksocketHook())
                return *hook;
        }
        for (const auto& connection : desired.connections) {
            if (connection.node == node.name)
                return connection.hook;
            if (connection.peerNode == node.name)
                return connection.peerHook;
        }
        return kernel::netgraphCreationHook(node.type).value_or("hook");
    }

    Result<> createMissing()
    {
        for (const auto& [name, node] : desired.nodes) {
            if (!node.managed || kernel.contains(name))
                continue;
            journal.record("shut down created netgraph node '" + name + "'",
                [this, name] { return session.shutdownNode(name); });
            if (auto result = session.createNode(name, node.type,
                    creationHookFor(node));
                !result)
                return fail("cannot create netgraph node '" + name
                    + "' of type '" + node.type + "': "
                    + result.error().message
                    + " (an unloaded node-type module or an unknown "
                      "creation hook for the type both fail this way)",
                    result.error().code);
            created.insert(name);
            kernel.emplace(name, NetgraphNodeInfo { name, node.type, 0, 0 });
            kernelHooks.emplace(name, std::vector<kernel::NetgraphHookInfo> {});
        }
        return {};
    }

    bool desiredEdge(const std::string& node, const std::string& hook,
        const std::string& peerNode, const std::string& peerHook) const
    {
        for (const auto& connection : desired.connections) {
            if (connection == DesiredConnection { node, hook, peerNode, peerHook }
                || connection.reversed()
                    == DesiredConnection { node, hook, peerNode, peerHook })
                return true;
        }
        return false;
    }

    Result<> disconnectUndesired()
    {
        for (const auto& [name, hooks] : kernelHooks) {
            auto desiredNode = desired.nodes.find(name);
            const bool manageHooks = desiredNode != desired.nodes.end()
                && desiredNode->second.manageHooks;
            for (const auto& hook : hooks) {
                if (desiredEdge(name, hook.hook, hook.peer.name, hook.peerHook))
                    continue;
                // Hooks of a node whose hooks stelleri does not
                // manage are left alone, except a hook a desired
                // connection needs, which must be freed.
                bool needed = false;
                for (const auto& connection : desired.connections) {
                    if ((connection.node == name && connection.hook == hook.hook)
                        || (connection.peerNode == name
                            && connection.peerHook == hook.hook))
                        needed = true;
                }
                if (!manageHooks && !needed)
                    continue;
                if (hook.peer.name.empty() && !manageHooks)
                    continue;
                journal.record("reconnect netgraph hook " + name + ":"
                        + hook.hook,
                    [this, name, hook] {
                        return session.connect(name, hook.hook, hook.peer.name,
                            hook.peerHook);
                    });
                if (auto result = session.disconnect(name, hook.hook); !result)
                    return result;
            }
        }
        return {};
    }

    Result<> connectMissing()
    {
        // Refresh hooks: creations and disconnects changed them, and
        // an edge may already exist in either direction.
        std::set<DesiredConnection> present;
        for (const auto& connection : desired.connections) {
            for (const auto& endpoint : { connection.node,
                     connection.peerNode }) {
                auto node = kernel.find(endpoint);
                if (node == kernel.end())
                    continue;
                auto hooks = session.listHooks(node->second);
                if (!hooks)
                    return std::unexpected(hooks.error());
                kernelHooks[endpoint] = hooks->hooks;
                for (const auto& hook : hooks->hooks)
                    present.insert({ endpoint, hook.hook, hook.peer.name,
                        hook.peerHook });
            }
        }
        for (const auto& connection : desired.connections) {
            if (present.contains(connection)
                || present.contains(connection.reversed()))
                continue;
            journal.record("disconnect netgraph connection "
                    + connection.describe(),
                [this, connection] {
                    return session.disconnect(connection.node, connection.hook);
                });
            if (auto result = session.connect(connection.node, connection.hook,
                    connection.peerNode, connection.peerHook);
                !result)
                return fail("cannot connect netgraph " + connection.describe()
                        + ": " + result.error().message,
                    result.error().code);
        }
        return {};
    }

    // Typed parameters, applied per node. `recordJournal` is false
    // when recreating a node during rollback.
    Result<> applyTyped(const DesiredNode& node, bool recordJournal = true)
    {
        const std::string& name = node.name;
        const DesiredNode* previous = runningNode(name);
        const bool isFresh = fresh(name);
        auto record = [&](std::string what, std::function<Result<>()> inverse) {
            if (recordJournal)
                journal.record(std::move(what), std::move(inverse));
        };

        if (node.hasEther) {
            auto state = session.etherState(name);
            if (!state)
                return std::unexpected(state.error());
            if (node.etherPromiscuous
                && *node.etherPromiscuous != state->promiscuous) {
                record("restore ether promiscuous on '" + name + "'",
                    [this, name, old = state->promiscuous] {
                        return session.etherSetPromiscuous(name, old);
                    });
                if (auto result = session.etherSetPromiscuous(name,
                        *node.etherPromiscuous);
                    !result)
                    return result;
            }
            if (node.etherAutoSource
                && *node.etherAutoSource != state->autoSource) {
                record("restore ether auto-source on '" + name + "'",
                    [this, name, old = state->autoSource] {
                        return session.etherSetAutoSource(name, old);
                    });
                if (auto result = session.etherSetAutoSource(name,
                        *node.etherAutoSource);
                    !result)
                    return result;
            }
            if (node.etherAddress
                && *node.etherAddress != state->ethernetAddress) {
                record("restore ether address on '" + name + "'",
                    [this, name, old = state->ethernetAddress] {
                        return session.etherSetAddress(name, old);
                    });
                if (auto result = session.etherSetAddress(name,
                        *node.etherAddress);
                    !result)
                    return result;
            }
            // No kernel getter for multicast membership: reconcile
            // against the previously committed list.
            const std::vector<std::string> before = previous
                ? previous->etherMulticast
                : std::vector<std::string> {};
            for (const auto& mac : node.etherMulticast) {
                if (std::find(before.begin(), before.end(), mac) != before.end())
                    continue;
                record("leave multicast " + mac + " on '" + name + "'",
                    [this, name, mac] {
                        return session.etherDeleteMulticast(name, mac);
                    });
                if (auto result = session.etherAddMulticast(name, mac); !result)
                    return result;
            }
            for (const auto& mac : before) {
                if (std::find(node.etherMulticast.begin(),
                        node.etherMulticast.end(), mac)
                    != node.etherMulticast.end())
                    continue;
                record("rejoin multicast " + mac + " on '" + name + "'",
                    [this, name, mac] {
                        return session.etherAddMulticast(name, mac);
                    });
                if (auto result = session.etherDeleteMulticast(name, mac);
                    !result)
                    return result;
            }
        }
        if (node.hasIface && node.ifacePointToPoint
            && (isFresh || !previous
                || previous->ifacePointToPoint != node.ifacePointToPoint)) {
            // No getter: nothing to journal to.
            if (auto result = session.ifaceSetPointToPoint(name,
                    *node.ifacePointToPoint);
                !result)
                return result;
        }
        if (node.hasBridge) {
            auto current = session.bridgeGetConfig(name);
            if (!current)
                return std::unexpected(current.error());
            kernel::NetgraphBridgeConfig wanted = *current;
            if (node.bridgeDebugLevel)
                wanted.debugLevel = static_cast<std::uint8_t>(
                    *node.bridgeDebugLevel);
            if (node.bridgeLoopTimeout)
                wanted.loopTimeout = *node.bridgeLoopTimeout;
            if (node.bridgeMaxStaleness)
                wanted.maxStaleness = *node.bridgeMaxStaleness;
            if (node.bridgeMinStableAge)
                wanted.minStableAge = *node.bridgeMinStableAge;
            if (!(wanted == *current)) {
                record("restore bridge config on '" + name + "'",
                    [this, name, old = *current] {
                        return session.bridgeSetConfig(name, old);
                    });
                if (auto result = session.bridgeSetConfig(name, wanted);
                    !result)
                    return result;
            }
            if (node.bridgePersistent
                && (isFresh || !previous
                    || previous->bridgePersistent != node.bridgePersistent)) {
                if (auto result = session.bridgeSetPersistent(name,
                        *node.bridgePersistent);
                    !result)
                    return result;
            }
        }
        if (node.hasVlan
            && (node.vlanEncapFromFilter || node.vlanEncapFromNomatch)) {
            auto encap = session.vlanGetEncap(name);
            if (!encap)
                return std::unexpected(encap.error());
            std::uint32_t wanted = *encap;
            if (node.vlanEncapFromFilter)
                wanted = *node.vlanEncapFromFilter ? wanted | 0x1
                                                    : wanted & ~0x1u;
            if (node.vlanEncapFromNomatch)
                wanted = *node.vlanEncapFromNomatch ? wanted | 0x2
                                                     : wanted & ~0x2u;
            if (wanted != *encap) {
                record("restore vlan encap flags on '" + name + "'",
                    [this, name, old = *encap] {
                        return session.vlanSetEncap(name, old);
                    });
                if (auto result = session.vlanSetEncap(name, wanted);
                    !result)
                    return result;
            }
        }
        if (node.hasPppoe) {
            if (node.pppoeMode) {
                auto mode = session.pppoeGetMode(name);
                if (!mode)
                    return std::unexpected(mode.error());
                if (pppoeYangMode(*mode) != *node.pppoeMode) {
                    record("restore pppoe mode on '" + name + "'",
                        [this, name, old = *mode] {
                            return session.pppoeSetMode(name, old);
                        });
                    if (auto result = session.pppoeSetMode(name,
                            pppoeKernelMode(*node.pppoeMode));
                        !result)
                        return result;
                }
            }
            if (node.pppoeAddress
                && (isFresh || !previous
                    || previous->pppoeAddress != node.pppoeAddress)) {
                if (auto result = session.pppoeSetAddress(name,
                        *node.pppoeAddress);
                    !result)
                    return result;
            }
        }
        if (node.hasSocket && node.socketLinger
            && (isFresh || !previous
                || previous->socketLinger != node.socketLinger)) {
            if (auto result = session.socketSetLinger(name, *node.socketLinger);
                !result)
                return result;
        }
        if (node.hasKsocket) {
            // One-way operations: applied on a fresh node, or when
            // the configured value changed. A managed node's change
            // already recreated it above; an unmanaged node's change
            // is attempted and the kernel may refuse.
            const bool changed = isFresh || !previous
                || !sameKsocketParams(node, *previous);
            if (changed && node.ksocketBindAddress) {
                if (auto result = session.ksocketBind(name,
                        { *node.ksocketBindAddress,
                            static_cast<std::uint16_t>(
                                node.ksocketBindPort.value_or(0)) });
                    !result)
                    return result;
            }
            if (changed && node.ksocketListenBacklog) {
                if (auto result = session.ksocketListen(name,
                        *node.ksocketListenBacklog);
                    !result)
                    return result;
            }
            if (changed && node.ksocketConnectAddress) {
                if (auto result = session.ksocketConnect(name,
                        { *node.ksocketConnectAddress,
                            static_cast<std::uint16_t>(
                                node.ksocketConnectPort.value_or(0)) });
                    !result)
                    return result;
            }
        }
        if (node.hasOne2many && (node.one2manyXmit || node.one2manyFail
                || !node.one2manyEnabledLinks.empty())) {
            auto current = session.one2manyGetConfig(name);
            if (!current)
                return std::unexpected(current.error());
            kernel::NetgraphOne2manyConfig wanted = *current;
            if (node.one2manyXmit) {
                wanted.xmitAlg = *node.one2manyXmit == "all"
                    ? kernel::NetgraphOne2manyXmit::All
                    : *node.one2manyXmit == "failover"
                        ? kernel::NetgraphOne2manyXmit::Failover
                        : kernel::NetgraphOne2manyXmit::RoundRobin;
            }
            if (node.one2manyFail) {
                wanted.failAlg = *node.one2manyFail == "notify"
                    ? kernel::NetgraphOne2manyFail::Notify
                    : kernel::NetgraphOne2manyFail::Manual;
            }
            if (!node.one2manyEnabledLinks.empty()) {
                wanted.enabledLinks.assign(
                    std::max<std::size_t>(wanted.enabledLinks.size(),
                        *std::max_element(node.one2manyEnabledLinks.begin(),
                            node.one2manyEnabledLinks.end())
                            + 1),
                    false);
                for (const auto link : node.one2manyEnabledLinks)
                    wanted.enabledLinks[link] = true;
            }
            if (!(wanted == *current)) {
                record("restore one2many config on '" + name + "'",
                    [this, name, old = *current] {
                        return session.one2manySetConfig(name, old);
                    });
                if (auto result = session.one2manySetConfig(name, wanted);
                    !result)
                    return result;
            }
        }
        if (node.hasEiface && node.eifaceAddress
            && (isFresh || !previous
                || previous->eifaceAddress != node.eifaceAddress)) {
            if (auto result = session.eifaceSetAddress(name,
                    *node.eifaceAddress);
                !result)
                return result;
        }
        if (node.hasPpp && !node.pppSession) {
            // With a session configured the bypass daemon is the
            // controlling entity and applies negotiated config
            // itself; the static leaves are its desired limits
            // (sent in the session fields' node), not a second
            // writer fighting it after negotiation.
            auto current = session.pppGetConfig(name);
            if (!current)
                return std::unexpected(current.error());
            kernel::NetgraphPppConfig wanted = *current;
            const auto& d = node.ppp;
            if (d.mrru)
                wanted.bundle.mrru = static_cast<std::uint16_t>(*d.mrru);
            if (d.multilink)
                wanted.bundle.enableMultilink = *d.multilink;
            if (d.recvShortSeq)
                wanted.bundle.recvShortSeq = *d.recvShortSeq;
            if (d.xmitShortSeq)
                wanted.bundle.xmitShortSeq = *d.xmitShortSeq;
            if (d.roundRobin)
                wanted.bundle.enableRoundRobin = *d.roundRobin;
            if (d.enableIp)
                wanted.bundle.enableIp = *d.enableIp;
            if (d.enableIpv6)
                wanted.bundle.enableIpv6 = *d.enableIpv6;
            if (d.enableAtalk)
                wanted.bundle.enableAtalk = *d.enableAtalk;
            if (d.enableIpx)
                wanted.bundle.enableIpx = *d.enableIpx;
            const auto compression = [](const std::string& text) {
                return text == "simple"
                    ? kernel::NetgraphPppCompression::Simple
                    : text == "full" ? kernel::NetgraphPppCompression::Full
                                     : kernel::NetgraphPppCompression::None;
            };
            if (d.compression)
                wanted.bundle.compression = compression(*d.compression);
            if (d.decompression)
                wanted.bundle.decompression = compression(*d.decompression);
            if (d.encryption)
                wanted.bundle.enableEncryption = *d.encryption;
            if (d.decryption)
                wanted.bundle.enableDecryption = *d.decryption;
            if (d.vjCompression)
                wanted.bundle.enableVjCompression = *d.vjCompression;
            if (d.vjDecompression)
                wanted.bundle.enableVjDecompression = *d.vjDecompression;
            for (const auto& link : d.links) {
                if (link.index >= wanted.links.size())
                    return fail("netgraph ppp node '" + name + "' link index "
                        + std::to_string(link.index) + " out of range");
                auto& target = wanted.links[link.index];
                if (link.enabled)
                    target.enableLink = *link.enabled;
                if (link.protoComp)
                    target.enableProtoComp = *link.protoComp;
                if (link.acfComp)
                    target.enableAcfComp = *link.acfComp;
                if (link.mru)
                    target.mru = static_cast<std::uint16_t>(*link.mru);
                if (link.latency)
                    target.latencyMs = *link.latency;
                if (link.bandwidth)
                    target.bandwidth = *link.bandwidth;
            }
            if (!(wanted == *current)) {
                record("restore ppp config on '" + name + "'",
                    [this, name, old = *current] {
                        return session.pppSetConfig(name, old);
                    });
                if (auto result = session.pppSetConfig(name, wanted); !result)
                    return result;
            }
        }
        if (node.hasPptpgre) {
            for (const auto& entry : node.pptpgreSessions) {
                const auto cid = static_cast<std::uint16_t>(entry.cid);
                auto current = session.pptpgreGetConfig(name, cid);
                kernel::NetgraphPptpgreConfig wanted;
                if (current)
                    wanted = *current;
                wanted.cid = cid;
                if (entry.enabled)
                    wanted.enabled = *entry.enabled;
                if (entry.delayedAck)
                    wanted.enableDelayedAck = *entry.delayedAck;
                if (entry.alwaysAck)
                    wanted.enableAlwaysAck = *entry.alwaysAck;
                if (entry.windowing)
                    wanted.enableWindowing = *entry.windowing;
                if (entry.peerCid)
                    wanted.peerCid = static_cast<std::uint16_t>(*entry.peerCid);
                if (entry.recvWin)
                    wanted.recvWin = static_cast<std::uint16_t>(*entry.recvWin);
                if (entry.peerPpd)
                    wanted.peerPpd = static_cast<std::uint16_t>(*entry.peerPpd);
                if (current && wanted == *current && !isFresh)
                    continue;
                if (current) {
                    record("restore pptpgre session " + std::to_string(cid)
                            + " on '" + name + "'",
                        [this, name, old = *current] {
                            return session.pptpgreSetConfig(name, old);
                        });
                }
                if (auto result = session.pptpgreSetConfig(name, wanted);
                    !result)
                    return result;
            }
        }
        if (node.hasL2tp && (node.l2tpEnabled || node.l2tpMatchId
                || node.l2tpTunnelId || node.l2tpPeerId || node.l2tpPeerWin
                || node.l2tpRexmitMax || node.l2tpRexmitMaxTo)) {
            auto current = session.l2tpGetConfig(name);
            if (!current)
                return std::unexpected(current.error());
            kernel::NetgraphL2tpConfig wanted = *current;
            if (node.l2tpEnabled)
                wanted.enabled = *node.l2tpEnabled;
            if (node.l2tpMatchId)
                wanted.matchId = *node.l2tpMatchId;
            if (node.l2tpTunnelId)
                wanted.tunnelId = static_cast<std::uint16_t>(*node.l2tpTunnelId);
            if (node.l2tpPeerId)
                wanted.peerId = static_cast<std::uint16_t>(*node.l2tpPeerId);
            if (node.l2tpPeerWin)
                wanted.peerWin = static_cast<std::uint16_t>(*node.l2tpPeerWin);
            if (node.l2tpRexmitMax)
                wanted.rexmitMax =
                    static_cast<std::uint16_t>(*node.l2tpRexmitMax);
            if (node.l2tpRexmitMaxTo)
                wanted.rexmitMaxToSec =
                    static_cast<std::uint16_t>(*node.l2tpRexmitMaxTo);
            if (!(wanted == *current)) {
                record("restore l2tp config on '" + name + "'",
                    [this, name, old = *current] {
                        return session.l2tpSetConfig(name, old);
                    });
                if (auto result = session.l2tpSetConfig(name, wanted); !result)
                    return result;
            }
        }
        if (node.hasCisco && (node.ciscoAddress || node.ciscoNetmask)) {
            auto current = session.ciscoGetConfig(name);
            if (!current)
                return std::unexpected(current.error());
            kernel::NetgraphCiscoConfig wanted = *current;
            if (node.ciscoAddress)
                wanted.address = *node.ciscoAddress;
            if (node.ciscoNetmask)
                wanted.netmask = *node.ciscoNetmask;
            if (!(wanted == *current)) {
                record("restore cisco ipaddr on '" + name + "'",
                    [this, name, old = *current] {
                        return session.ciscoSetConfig(name, old);
                    });
                if (auto result = session.ciscoSetConfig(name, wanted);
                    !result)
                    return result;
            }
        }
        if (node.hasL2tp && node.l2tpInitialSeq
            && (isFresh || !previous
                || previous->l2tpInitialSeq != node.l2tpInitialSeq)) {
            // NGM_L2TP_SET_SEQ is only valid before enabling. If
            // the kernel tunnel is enabled and the sequence
            // changed, refuse: silently skipping would claim a
            // handoff state the kernel does not have.
            auto current = session.l2tpGetConfig(name);
            if (current && current->enabled && !isFresh)
                return fail("netgraph l2tp node '" + name
                    + "': initial-sequence changed on an enabled "
                      "tunnel; disable the tunnel (or recreate a "
                      "managed node) before setting sequence numbers");
            if (auto result = session.l2tpSetSeq(name,
                    *node.l2tpInitialSeq);
                !result)
                return result;
        }
        if (node.hasPipe) {
            auto current = session.pipeGetConfig(name);
            if (!current)
                return std::unexpected(current.error());
            kernel::NetgraphPipeConfig wanted = *current;
            const auto& d = node.pipe;
            if (d.bandwidth)
                wanted.bandwidth = *d.bandwidth;
            if (d.delayUsec)
                wanted.delayUsec = *d.delayUsec;
            if (d.headerOffset)
                wanted.headerOffset = *d.headerOffset;
            if (d.overhead)
                wanted.overhead = *d.overhead;
            const auto mergeHook = [](const DesiredNode::PipeDesired::Hook&
                                          from,
                                       kernel::NetgraphPipeHookConfig& to) {
                if (from.bandwidth)
                    to.bandwidth = *from.bandwidth;
                if (from.ber)
                    to.ber = *from.ber;
                if (from.qinLimit)
                    to.qinSizeLimit = *from.qinLimit;
                if (from.qoutLimit)
                    to.qoutSizeLimit = *from.qoutLimit;
                if (from.duplicate)
                    to.duplicate = *from.duplicate;
                if (from.drr)
                    to.drr = *from.drr;
                if (from.fifo)
                    to.fifo = *from.fifo;
                if (from.wfq)
                    to.wfq = *from.wfq;
                if (from.droptail)
                    to.droptail = *from.droptail;
                if (from.drophead)
                    to.drophead = *from.drophead;
            };
            mergeHook(d.downstream, wanted.downstream);
            mergeHook(d.upstream, wanted.upstream);
            if (!(wanted == *current)) {
                record("restore pipe config on '" + name + "'",
                    [this, name, old = *current] {
                        return session.pipeSetConfig(name, old);
                    });
                if (auto result = session.pipeSetConfig(name, wanted);
                    !result)
                    return result;
            }
        }
        if (node.hasHub && node.hubPersistent && *node.hubPersistent
            && (isFresh || !previous
                || previous->hubPersistent != node.hubPersistent)) {
            if (auto result = session.hubSetPersistent(name); !result)
                return result;
        }
        return {};
    }

    /// Parameters whose hook must exist first: l2tp session config
    /// and etf filters (match hook). Applied after connections.
    Result<> applyPostConnect(const DesiredNode& node,
        bool recordJournal = true)
    {
        const std::string& name = node.name;
        const DesiredNode* previous = runningNode(name);
        auto record = [&](std::string what, std::function<Result<>()> inverse) {
            if (recordJournal)
                journal.record(std::move(what), std::move(inverse));
        };
        if (node.hasL2tp) {
            for (const auto& entry : node.l2tpSessions) {
                const auto sessionId =
                    static_cast<std::uint16_t>(entry.sessionId);
                auto current = session.l2tpGetSessionConfig(name, sessionId);
                kernel::NetgraphL2tpSessionConfig wanted;
                if (current)
                    wanted = *current;
                wanted.sessionId = sessionId;
                if (entry.peerId)
                    wanted.peerId = static_cast<std::uint16_t>(*entry.peerId);
                if (entry.controlDseq)
                    wanted.controlDseq = *entry.controlDseq;
                if (entry.enableDseq)
                    wanted.enableDseq = *entry.enableDseq;
                if (entry.includeLength)
                    wanted.includeLength = *entry.includeLength;
                if (current && wanted == *current && !fresh(name))
                    continue;
                if (current) {
                    record("restore l2tp session " + std::to_string(sessionId)
                            + " on '" + name + "'",
                        [this, name, old = *current] {
                            return session.l2tpSetSessionConfig(name, old);
                        });
                }
                if (auto result = session.l2tpSetSessionConfig(name, wanted);
                    !result)
                    return result;
            }
        }
        if (node.hasEtf) {
            // No getter/delete: reconcile against previously
            // committed filters. Removals were handled by node
            // recreation (managed) or refused (unmanaged) earlier.
            const std::vector<kernel::NetgraphEtfFilter> before =
                (previous && !fresh(name)) ? previous->etfFilters
                                           : std::vector<kernel::NetgraphEtfFilter> {};
            for (const auto& filter : node.etfFilters) {
                if (std::find(before.begin(), before.end(), filter)
                    != before.end())
                    continue;
                if (auto result = session.etfSetFilter(name, filter); !result)
                    return result;
            }
        }
        if (node.hasAtm) {
            // CPCS init needs the dynamic hook connected. A
            // changed entry is terminated and re-initialized;
            // rollback restores the previous entry the same way.
            for (const auto& cpcs : node.atmCpcs) {
                const kernel::NetgraphAtmCpcsConfig* before = nullptr;
                if (previous && !fresh(name)) {
                    for (const auto& candidate : previous->atmCpcs) {
                        if (candidate.hook == cpcs.hook)
                            before = &candidate;
                    }
                }
                if (before && *before == cpcs)
                    continue;
                if (before) {
                    record("restore atm cpcs on '" + name + ":"
                            + cpcs.hook + "'",
                        [this, name, old = *before] {
                            if (auto result = session.atmCpcsTerm(name,
                                    old.hook);
                                !result)
                                return result;
                            return session.atmCpcsInit(name, old);
                        });
                    if (auto result = session.atmCpcsTerm(name, cpcs.hook);
                        !result)
                        return result;
                } else {
                    record("terminate atm cpcs on '" + name + ":"
                            + cpcs.hook + "'",
                        [this, name, hook = cpcs.hook] {
                            return session.atmCpcsTerm(name, hook);
                        });
                }
                if (auto result = session.atmCpcsInit(name, cpcs); !result)
                    return result;
            }
        }
        if (node.hasTcpmss) {
            // No getter: reconcile against previously committed
            // hook config (fresh nodes get all of it).
            for (const auto& hook : node.tcpmssHooks) {
                const bool unchanged = previous && !fresh(name)
                    && std::find(previous->tcpmssHooks.begin(),
                           previous->tcpmssHooks.end(), hook)
                        != previous->tcpmssHooks.end();
                if (unchanged)
                    continue;
                if (auto result = session.tcpmssSetConfig(name, hook);
                    !result)
                    return result;
            }
        }
        return {};
    }


    Result<> applyVlanFilters(const DesiredNode& node,
        bool recordJournal = true)
    {
        const std::string& name = node.name;
        auto record = [&](std::string what, std::function<Result<>()> inverse) {
            if (recordJournal)
                journal.record(std::move(what), std::move(inverse));
        };
        if (!node.hasVlan)
            return {};
        // NGM_VLAN_ADD_FILTER requires the referenced hook to
        // exist, so filters are applied after connections.
        auto table = session.vlanGetTable(name);
        if (!table)
            return std::unexpected(table.error());
        for (const auto& filter : node.vlanFilters) {
            if (std::find(table->begin(), table->end(), filter)
                != table->end())
                continue;
            record("delete vlan filter " + std::to_string(filter.vid)
                    + " on '" + name + "'",
                [this, name, filter] {
                    return session.vlanDeleteFilter(name, filter);
                });
            if (auto result = session.vlanAddFilter(name, filter); !result)
                return result;
        }
        for (const auto& filter : *table) {
            if (std::find(node.vlanFilters.begin(), node.vlanFilters.end(),
                    filter)
                != node.vlanFilters.end())
                continue;
            record("restore vlan filter " + std::to_string(filter.vid)
                    + " on '" + name + "'",
                [this, name, filter] {
                    return session.vlanAddFilter(name, filter);
                });
            if (auto result = session.vlanDeleteFilter(name, filter);
                !result)
                return result;
        }
        return {};
    }

    Result<> applyBpf(const DesiredNode& node, bool recordJournal = true)
    {
        if (!node.hasBpf)
            return {};
        for (const auto& program : node.bpfPrograms) {
            auto current = session.bpfGetProgram(node.name, program.hook);
            if (current && *current == program)
                continue;
            if (recordJournal && current) {
                journal.record("restore bpf program on '" + node.name + ":"
                        + program.hook + "'",
                    [this, name = node.name, old = *current] {
                        return session.bpfSetProgram(name, old);
                    });
            }
            // With no previous program there is no kernel operation
            // to remove one; a rollback leaves the new program.
            if (auto result = session.bpfSetProgram(node.name, program);
                !result)
                return result;
        }
        return {};
    }

    Result<> applyPppoeSessions(const DesiredNode& node)
    {
        if (!node.hasPppoe)
            return {};
        const DesiredNode* previous = runningNode(node.name);
        for (const auto& sessionEntry : node.pppoeSessions) {
            const bool unchanged = previous && !fresh(node.name)
                && std::find(previous->pppoeSessions.begin(),
                       previous->pppoeSessions.end(), sessionEntry)
                    != previous->pppoeSessions.end();
            if (unchanged)
                continue;
            const auto role = sessionEntry.role == "listen"
                ? kernel::NetgraphPppoeRole::Listen
                : sessionEntry.role == "offer"
                    ? kernel::NetgraphPppoeRole::Offer
                    : kernel::NetgraphPppoeRole::Client;
            if (auto result = session.pppoeSession(node.name, role,
                    sessionEntry.hook,
                    sessionEntry.serviceName.value_or(""));
                !result)
                return result;
        }
        return {};
    }

    Result<> run()
    {
        if (auto result = loadSnapshot(); !result)
            return result;
        if (auto result = validate(); !result)
            return result;
        Result<> result = deleteRemovedPppSessions();
        if (result)
            result = shutdownRemovedAndReplaced();
        if (result)
            result = createMissing();
        if (result)
            result = removeKernelSessions();
        if (result)
            result = disconnectUndesired();
        if (result) {
            for (const auto& [name, node] : desired.nodes) {
                [[maybe_unused]] auto unused = name;
                result = applyTyped(node);
                if (!result)
                    break;
            }
        }
        if (result)
            result = connectMissing();
        if (result) {
            for (const auto& [name, node] : desired.nodes) {
                [[maybe_unused]] auto unused = name;
                result = applyVlanFilters(node);
                if (!result)
                    break;
                result = applyBpf(node);
                if (!result)
                    break;
                result = applyPppoeSessions(node);
                if (!result)
                    break;
                result = applyPostConnect(node);
                if (!result)
                    break;
            }
        }
        if (result)
            result = applyPppSessions();
        if (!result) {
            const std::string rollbackFailures = journal.rollback();
            if (!rollbackFailures.empty())
                return fail(result.error().message
                        + " (rollback incomplete: " + rollbackFailures + ")",
                    result.error().code);
            return result;
        }
        return {};
    }
};

void unlinkChildren(const libyang::DataNode& parent, const char* name)
{
    for (auto child : yang::children(parent, name, kModule))
        child.unlink();
}

void update(libyang::DataNode& parent, const std::string& path,
    const std::string& value)
{
    parent.newPath(path, value, libyang::CreationOptions::Update);
}

std::string boolText(bool value)
{
    return value ? "true" : "false";
}

/// Link number of a bridge linkN hook, or nullopt for uplinkN and
/// anything else (NGM_BRIDGE_GET_STATS takes the link number; how
/// uplink hooks are numbered is not documented in ng_bridge(4), so
/// their statistics are not reported rather than guessed).
std::optional<std::uint32_t> bridgeLinkNumber(const std::string& hook)
{
    if (!hook.starts_with("link"))
        return std::nullopt;
    try {
        std::size_t used = 0;
        const auto number = std::stoul(hook.substr(4), &used);
        if (used != hook.size() - 4)
            return std::nullopt;
        return static_cast<std::uint32_t>(number);
    } catch (...) {
        return std::nullopt;
    }
}

std::optional<std::int32_t> one2manyLinkNumber(const std::string& hook)
{
    if (hook == "one")
        return -1;
    if (!hook.starts_with("many"))
        return std::nullopt;
    try {
        std::size_t used = 0;
        const auto number = std::stoi(hook.substr(4), &used);
        if (used != hook.size() - 4)
            return std::nullopt;
        return number;
    } catch (...) {
        return std::nullopt;
    }
}

} // namespace

// Default typed operations: the real session overrides every one.
#define STELLERI_NETGRAPH_UNSUPPORTED(...)                                     \
    return fail("netgraph operation not implemented by this session")

Result<kernel::NetgraphEtherState> NetgraphSession::etherState(
    const std::string&)
{
    STELLERI_NETGRAPH_UNSUPPORTED();
}
Result<> NetgraphSession::etherSetPromiscuous(const std::string&, bool)
{
    STELLERI_NETGRAPH_UNSUPPORTED();
}
Result<> NetgraphSession::etherSetAutoSource(const std::string&, bool)
{
    STELLERI_NETGRAPH_UNSUPPORTED();
}
Result<> NetgraphSession::etherSetAddress(const std::string&, const std::string&)
{
    STELLERI_NETGRAPH_UNSUPPORTED();
}
Result<> NetgraphSession::etherAddMulticast(const std::string&,
    const std::string&)
{
    STELLERI_NETGRAPH_UNSUPPORTED();
}
Result<> NetgraphSession::etherDeleteMulticast(const std::string&,
    const std::string&)
{
    STELLERI_NETGRAPH_UNSUPPORTED();
}
Result<kernel::NetgraphIfaceState> NetgraphSession::ifaceState(
    const std::string&)
{
    STELLERI_NETGRAPH_UNSUPPORTED();
}
Result<> NetgraphSession::ifaceSetPointToPoint(const std::string&, bool)
{
    STELLERI_NETGRAPH_UNSUPPORTED();
}
Result<kernel::NetgraphBridgeConfig> NetgraphSession::bridgeGetConfig(
    const std::string&)
{
    STELLERI_NETGRAPH_UNSUPPORTED();
}
Result<> NetgraphSession::bridgeSetConfig(const std::string&,
    const kernel::NetgraphBridgeConfig&)
{
    STELLERI_NETGRAPH_UNSUPPORTED();
}
Result<> NetgraphSession::bridgeSetPersistent(const std::string&, bool)
{
    STELLERI_NETGRAPH_UNSUPPORTED();
}
Result<std::vector<kernel::NetgraphBridgeHost>> NetgraphSession::bridgeGetTable(
    const std::string&)
{
    STELLERI_NETGRAPH_UNSUPPORTED();
}
Result<kernel::NetgraphBridgeLinkStats> NetgraphSession::bridgeGetLinkStats(
    const std::string&, std::uint32_t)
{
    STELLERI_NETGRAPH_UNSUPPORTED();
}
Result<std::vector<kernel::NetgraphVlanFilter>> NetgraphSession::vlanGetTable(
    const std::string&)
{
    STELLERI_NETGRAPH_UNSUPPORTED();
}
Result<> NetgraphSession::vlanAddFilter(const std::string&,
    const kernel::NetgraphVlanFilter&)
{
    STELLERI_NETGRAPH_UNSUPPORTED();
}
Result<> NetgraphSession::vlanDeleteFilter(const std::string&,
    const kernel::NetgraphVlanFilter&)
{
    STELLERI_NETGRAPH_UNSUPPORTED();
}
Result<std::uint32_t> NetgraphSession::vlanGetEncap(const std::string&)
{
    STELLERI_NETGRAPH_UNSUPPORTED();
}
Result<> NetgraphSession::vlanSetEncap(const std::string&, std::uint32_t)
{
    STELLERI_NETGRAPH_UNSUPPORTED();
}
Result<std::string> NetgraphSession::pppoeGetMode(const std::string&)
{
    STELLERI_NETGRAPH_UNSUPPORTED();
}
Result<> NetgraphSession::pppoeSetMode(const std::string&, const std::string&)
{
    STELLERI_NETGRAPH_UNSUPPORTED();
}
Result<> NetgraphSession::pppoeSetAddress(const std::string&, const std::string&)
{
    STELLERI_NETGRAPH_UNSUPPORTED();
}
Result<kernel::NetgraphPppoeStatus> NetgraphSession::pppoeGetStatus(
    const std::string&)
{
    STELLERI_NETGRAPH_UNSUPPORTED();
}
Result<> NetgraphSession::pppoeSession(const std::string&,
    kernel::NetgraphPppoeRole, const std::string&, const std::string&)
{
    STELLERI_NETGRAPH_UNSUPPORTED();
}
Result<> NetgraphSession::socketSetLinger(const std::string&, bool)
{
    STELLERI_NETGRAPH_UNSUPPORTED();
}
Result<> NetgraphSession::ksocketBind(const std::string&,
    const kernel::NetgraphSocketAddress&)
{
    STELLERI_NETGRAPH_UNSUPPORTED();
}
Result<> NetgraphSession::ksocketConnect(const std::string&,
    const kernel::NetgraphSocketAddress&)
{
    STELLERI_NETGRAPH_UNSUPPORTED();
}
Result<> NetgraphSession::ksocketListen(const std::string&, std::uint32_t)
{
    STELLERI_NETGRAPH_UNSUPPORTED();
}
Result<std::optional<kernel::NetgraphSocketAddress>>
NetgraphSession::ksocketGetName(const std::string&, bool)
{
    STELLERI_NETGRAPH_UNSUPPORTED();
}
Result<> NetgraphSession::bpfSetProgram(const std::string&,
    const kernel::NetgraphBpfProgram&)
{
    STELLERI_NETGRAPH_UNSUPPORTED();
}
Result<kernel::NetgraphBpfProgram> NetgraphSession::bpfGetProgram(
    const std::string&, const std::string&)
{
    STELLERI_NETGRAPH_UNSUPPORTED();
}
Result<kernel::NetgraphBpfHookStats> NetgraphSession::bpfGetStats(
    const std::string&, const std::string&)
{
    STELLERI_NETGRAPH_UNSUPPORTED();
}
Result<kernel::NetgraphOne2manyConfig> NetgraphSession::one2manyGetConfig(
    const std::string&)
{
    STELLERI_NETGRAPH_UNSUPPORTED();
}
Result<> NetgraphSession::one2manySetConfig(const std::string&,
    const kernel::NetgraphOne2manyConfig&)
{
    STELLERI_NETGRAPH_UNSUPPORTED();
}
Result<kernel::NetgraphOne2manyLinkStats> NetgraphSession::one2manyGetLinkStats(
    const std::string&, std::int32_t)
{
    STELLERI_NETGRAPH_UNSUPPORTED();
}
Result<kernel::NetgraphTeeStats> NetgraphSession::teeGetStats(const std::string&)
{
    STELLERI_NETGRAPH_UNSUPPORTED();
}

Result<kernel::NetgraphEifaceState> NetgraphSession::eifaceState(
    const std::string&)
{
    STELLERI_NETGRAPH_UNSUPPORTED();
}
Result<> NetgraphSession::eifaceSetAddress(const std::string&,
    const std::string&)
{
    STELLERI_NETGRAPH_UNSUPPORTED();
}
Result<kernel::NetgraphPppConfig> NetgraphSession::pppGetConfig(
    const std::string&)
{
    STELLERI_NETGRAPH_UNSUPPORTED();
}
Result<> NetgraphSession::pppSetConfig(const std::string&,
    const kernel::NetgraphPppConfig&)
{
    STELLERI_NETGRAPH_UNSUPPORTED();
}
Result<kernel::NetgraphPppLinkStats> NetgraphSession::pppGetLinkStats(
    const std::string&, std::uint16_t)
{
    STELLERI_NETGRAPH_UNSUPPORTED();
}
Result<kernel::NetgraphPptpgreConfig> NetgraphSession::pptpgreGetConfig(
    const std::string&, std::uint16_t)
{
    STELLERI_NETGRAPH_UNSUPPORTED();
}
Result<> NetgraphSession::pptpgreSetConfig(const std::string&,
    const kernel::NetgraphPptpgreConfig&)
{
    STELLERI_NETGRAPH_UNSUPPORTED();
}
Result<kernel::NetgraphPptpgreStats> NetgraphSession::pptpgreGetStats(
    const std::string&)
{
    STELLERI_NETGRAPH_UNSUPPORTED();
}
Result<kernel::NetgraphL2tpConfig> NetgraphSession::l2tpGetConfig(
    const std::string&)
{
    STELLERI_NETGRAPH_UNSUPPORTED();
}
Result<> NetgraphSession::l2tpSetConfig(const std::string&,
    const kernel::NetgraphL2tpConfig&)
{
    STELLERI_NETGRAPH_UNSUPPORTED();
}
Result<kernel::NetgraphL2tpSessionConfig>
NetgraphSession::l2tpGetSessionConfig(const std::string&, std::uint16_t)
{
    STELLERI_NETGRAPH_UNSUPPORTED();
}
Result<> NetgraphSession::l2tpSetSessionConfig(const std::string&,
    const kernel::NetgraphL2tpSessionConfig&)
{
    STELLERI_NETGRAPH_UNSUPPORTED();
}
Result<kernel::NetgraphL2tpStats> NetgraphSession::l2tpGetStats(
    const std::string&)
{
    STELLERI_NETGRAPH_UNSUPPORTED();
}
Result<kernel::NetgraphL2tpSessionStats> NetgraphSession::l2tpGetSessionStats(
    const std::string&, std::uint16_t)
{
    STELLERI_NETGRAPH_UNSUPPORTED();
}
Result<kernel::NetgraphCiscoConfig> NetgraphSession::ciscoGetConfig(
    const std::string&)
{
    STELLERI_NETGRAPH_UNSUPPORTED();
}
Result<> NetgraphSession::ciscoSetConfig(const std::string&,
    const kernel::NetgraphCiscoConfig&)
{
    STELLERI_NETGRAPH_UNSUPPORTED();
}
Result<kernel::NetgraphCiscoStats> NetgraphSession::ciscoGetStats(
    const std::string&)
{
    STELLERI_NETGRAPH_UNSUPPORTED();
}
Result<> NetgraphSession::etfSetFilter(const std::string&,
    const kernel::NetgraphEtfFilter&)
{
    STELLERI_NETGRAPH_UNSUPPORTED();
}
Result<> NetgraphSession::hubSetPersistent(const std::string&)
{
    STELLERI_NETGRAPH_UNSUPPORTED();
}
Result<kernel::NetgraphAtmState> NetgraphSession::atmState(const std::string&)
{
    STELLERI_NETGRAPH_UNSUPPORTED();
}

Result<kernel::NetgraphEtfStats> NetgraphSession::etfGetStats(
    const std::string&)
{
    STELLERI_NETGRAPH_UNSUPPORTED();
}

Result<kernel::NetgraphHoleHookStats> NetgraphSession::holeGetStats(
    const std::string&, const std::string&)
{
    STELLERI_NETGRAPH_UNSUPPORTED();
}

Result<> NetgraphSession::l2tpSetSeq(const std::string&,
    const kernel::NetgraphL2tpSeqConfig&)
{
    STELLERI_NETGRAPH_UNSUPPORTED();
}

Result<> NetgraphSession::atmCpcsInit(const std::string&,
    const kernel::NetgraphAtmCpcsConfig&)
{
    STELLERI_NETGRAPH_UNSUPPORTED();
}

Result<> NetgraphSession::atmCpcsTerm(const std::string&,
    const std::string&)
{
    STELLERI_NETGRAPH_UNSUPPORTED();
}

Result<std::vector<kernel::NetgraphAtmVcc>> NetgraphSession::atmGetVccs(
    const std::string&)
{
    STELLERI_NETGRAPH_UNSUPPORTED();
}

Result<kernel::NetgraphAtmStats> NetgraphSession::atmGetStats(
    const std::string&)
{
    STELLERI_NETGRAPH_UNSUPPORTED();
}

Result<kernel::NetgraphPipeConfig> NetgraphSession::pipeGetConfig(
    const std::string&)
{
    STELLERI_NETGRAPH_UNSUPPORTED();
}

Result<> NetgraphSession::pipeSetConfig(const std::string&,
    const kernel::NetgraphPipeConfig&)
{
    STELLERI_NETGRAPH_UNSUPPORTED();
}

Result<kernel::NetgraphPipeStats> NetgraphSession::pipeGetStats(
    const std::string&)
{
    STELLERI_NETGRAPH_UNSUPPORTED();
}

Result<> NetgraphSession::tcpmssSetConfig(const std::string&,
    const kernel::NetgraphTcpmssConfig&)
{
    STELLERI_NETGRAPH_UNSUPPORTED();
}

Result<kernel::NetgraphTcpmssHookStats> NetgraphSession::tcpmssGetStats(
    const std::string&, const std::string&)
{
    STELLERI_NETGRAPH_UNSUPPORTED();
}
#undef STELLERI_NETGRAPH_UNSUPPORTED

NetgraphPlugin::NetgraphPlugin(Backend backend)
    : m_backend(std::move(backend))
{
    if (!m_backend.open) {
        m_backend.open = []() -> Result<std::unique_ptr<NetgraphSession>> {
            auto socket = kernel::NetgraphSocket::open();
            if (!socket)
                return std::unexpected(socket.error());
            return std::make_unique<SocketSession>(std::move(*socket));
        };
    }
    if (!m_backend.pppDaemon) {
        m_backend.pppDaemon = [](const std::string& socketPath,
                                  const std::string& verb,
                                  const std::vector<kernel::PppDaemonField>&
                                      fields) {
            return kernel::pppDaemonRequest(socketPath, verb, fields);
        };
    }
}

std::vector<std::string> NetgraphPlugin::roots() const
{
    // network-instances so a commit touching only schema-mounted
    // netgraph data still triggers reconciliation (same root the
    // interfaces plugin declares for mounted interfaces); apply is
    // idempotent when the graph did not change.
    // The keystore is a root too: rotating a symmetric key a PPP
    // session auth reference points at changes no netgraph leaf,
    // but the daemon must be re-pushed the new secret.
    return { kRootPath, "/ietf-network-instance:network-instances",
        "/ietf-keystore:keystore" };
}

Result<> NetgraphPlugin::apply(const std::optional<libyang::DataNode>& candidate,
    const std::optional<libyang::DataNode>& running)
{
    auto desiredParsed = parseGraph(candidate);
    if (!desiredParsed)
        return std::unexpected(desiredParsed.error());
    auto previousParsed = parseGraph(running);
    if (!previousParsed)
        return std::unexpected(previousParsed.error());
    const DesiredGraph& desired = *desiredParsed;
    const DesiredGraph& previous = *previousParsed;
    if (desired.nodes.empty() && desired.connections.empty()
        && previous.nodes.empty() && previous.connections.empty())
        return {};
    auto session = m_backend.open();
    if (!session)
        return std::unexpected(session.error());
    Reconciler reconciler { **session, desired, previous, {}, {}, {}, {},
        m_backend.pppDaemon };
    return reconciler.run();
}

Result<> NetgraphPlugin::provideOperational(
    std::optional<libyang::DataNode>& root, libyang::Context& ctx)
{
    try {
        std::optional<libyang::DataNode> container = yang::subtree(root,
            kRootPath);
        if (!container) {
            auto created = ctx.newPath(kRootPath);
            if (!root) {
                root = std::move(created);
            } else {
                root->mergeWithSiblings(std::move(created));
            }
            container = yang::subtree(root, kRootPath);
            if (!container)
                return fail("cannot create stelleri-netgraph operational tree");
        }

        auto session = m_backend.open();
        std::optional<std::string> unavailable;
        std::vector<NetgraphNodeInfo> nodes;
        std::vector<kernel::NetgraphTypeInfo> types;
        std::map<std::uint32_t, std::vector<kernel::NetgraphHookInfo>> hooksById;
        if (!session) {
            unavailable = session.error().message;
        } else {
            auto listed = (*session)->listNodes();
            if (!listed) {
                unavailable = listed.error().message;
            } else {
                nodes = *listed;
                if (auto listedTypes = (*session)->listTypes())
                    types = *listedTypes;
                for (const auto& node : nodes) {
                    if (auto hooks = (*session)->listHooks(node))
                        hooksById.emplace(node.id, hooks->hooks);
                }
            }
        }

        // Populate the top-level container and every mounted
        // container present in the operational tree from the one
        // kernel snapshot; mounted containers are not invented
        // under mounts that have none.
        auto populate = [&](libyang::DataNode container) {
        // Netgraph being unavailable (module not loaded) is state,
        // not a failure of the whole operational datastore: report
        // available=false with the error and empty lists rather
        // than inventing a graph.
        update(container, "available", boolText(!unavailable));
        unlinkChildren(container, "error");
        if (unavailable)
            update(container, "error", *unavailable);

        // The state container is config-false throughout, so it is
        // rebuilt wholesale each time.
        unlinkChildren(container, "state");
        if (!unavailable) {
            for (const auto& node : nodes) {
                const std::string base = "state/node[id='"
                    + std::to_string(node.id) + "']";
                update(container, base + "/name", node.name);
                update(container, base + "/type", node.type);
                update(container, base + "/hook-count",
                    std::to_string(node.hooks));
                auto hooks = hooksById.find(node.id);
                if (hooks == hooksById.end())
                    continue;
                for (const auto& hook : hooks->second) {
                    const std::string hookBase = base + "/hook[name='"
                        + hook.hook + "']";
                    update(container, hookBase + "/peer-node", hook.peer.name);
                    update(container, hookBase + "/peer-hook", hook.peerHook);
                    update(container, hookBase + "/peer-id",
                        std::to_string(hook.peer.id));
                    update(container, hookBase + "/peer-type", hook.peer.type);
                }
            }
            for (const auto& type : types) {
                const std::string base = "state/type[name='" + type.name + "']";
                update(container, base + "/hook-count",
                    std::to_string(type.hooks));
            }
        }

        // Merge state into the configured node entries. Typed state
        // that cannot be read (node vanished, type mismatch) is
        // omitted, never invented.
        std::map<std::string, const NetgraphNodeInfo*> byName;
        for (const auto& node : nodes) {
            if (!node.name.empty())
                byName.emplace(node.name, &node);
        }
        for (auto entry : yang::children(container, "node", kModule)) {
            const std::string name = yang::value(entry, "name", kModule)
                                         .value_or("");
            const std::string type = yang::value(entry, "type", kModule)
                                         .value_or("");
            auto found = byName.find(name);
            const bool present = !unavailable && found != byName.end();
            update(entry, "present", boolText(present));
            unlinkChildren(entry, "id");
            unlinkChildren(entry, "hook-count");
            unlinkChildren(entry, "kernel-type");
            if (!present || !session)
                continue;
            update(entry, "kernel-type", found->second->type);
            update(entry, "id", std::to_string(found->second->id));
            update(entry, "hook-count",
                std::to_string(found->second->hooks));
            auto& graph = **session;
            std::vector<kernel::NetgraphHookInfo> hooks;
            if (auto listed = hooksById.find(found->second->id);
                listed != hooksById.end())
                hooks = listed->second;

            if (type == "ether") {
                if (auto state = graph.etherState(name)) {
                    entry.newPath("ether/promiscuous-state",
                        boolText(state->promiscuous),
                        libyang::CreationOptions::Update);
                    entry.newPath("ether/auto-source-state",
                        boolText(state->autoSource),
                        libyang::CreationOptions::Update);
                    entry.newPath("ether/ethernet-address-state",
                        state->ethernetAddress,
                        libyang::CreationOptions::Update);
                    entry.newPath("ether/interface-name", state->interfaceName,
                        libyang::CreationOptions::Update);
                    entry.newPath("ether/interface-index",
                        std::to_string(state->interfaceIndex),
                        libyang::CreationOptions::Update);
                }
            } else if (type == "iface") {
                if (auto state = graph.ifaceState(name)) {
                    entry.newPath("iface/interface-name",
                        state->interfaceName,
                        libyang::CreationOptions::Update);
                    entry.newPath("iface/interface-index",
                        std::to_string(state->interfaceIndex),
                        libyang::CreationOptions::Update);
                }
            } else if (type == "bridge") {
                if (auto bridge = yang::child(entry, "bridge", kModule)) {
                    unlinkChildren(*bridge, "host");
                    unlinkChildren(*bridge, "link-statistics");
                }
                if (auto table = graph.bridgeGetTable(name)) {
                    for (const auto& host : *table) {
                        const std::string base = "bridge/host[address='"
                            + host.address + "']";
                        update(entry, base + "/hook", host.hook);
                        update(entry, base + "/age", std::to_string(host.age));
                        update(entry, base + "/staleness",
                            std::to_string(host.staleness));
                    }
                }
                for (const auto& hook : hooks) {
                    auto link = bridgeLinkNumber(hook.hook);
                    if (!link)
                        continue;
                    auto stats = graph.bridgeGetLinkStats(name, *link);
                    if (!stats)
                        continue;
                    const std::string base = "bridge/link-statistics[hook='"
                        + hook.hook + "']";
                    const std::pair<const char*, std::uint64_t> leaves[] = {
                        { "recv-octets", stats->recvOctets },
                        { "recv-packets", stats->recvPackets },
                        { "recv-multicasts", stats->recvMulticasts },
                        { "recv-broadcasts", stats->recvBroadcasts },
                        { "recv-unknown", stats->recvUnknown },
                        { "recv-runts", stats->recvRunts },
                        { "recv-invalid", stats->recvInvalid },
                        { "xmit-octets", stats->xmitOctets },
                        { "xmit-packets", stats->xmitPackets },
                        { "xmit-multicasts", stats->xmitMulticasts },
                        { "xmit-broadcasts", stats->xmitBroadcasts },
                        { "loop-drops", stats->loopDrops },
                        { "loop-detects", stats->loopDetects },
                        { "memory-failures", stats->memoryFailures },
                    };
                    for (const auto& [leaf, value] : leaves)
                        update(entry, base + "/" + leaf, std::to_string(value));
                }
            } else if (type == "pppoe") {
                if (auto status = graph.pppoeGetStatus(name)) {
                    entry.newPath("pppoe/packets-in",
                        std::to_string(status->packetsIn),
                        libyang::CreationOptions::Update);
                    entry.newPath("pppoe/packets-out",
                        std::to_string(status->packetsOut),
                        libyang::CreationOptions::Update);
                }
            } else if (type == "ksocket") {
                for (const bool peer : { false, true }) {
                    auto address = graph.ksocketGetName(name, peer);
                    if (!address || !*address)
                        continue;
                    const std::string text = (*address)->address + ":"
                        + std::to_string((*address)->port);
                    entry.newPath(peer ? "ksocket/peer-address"
                                       : "ksocket/local-address",
                        text, libyang::CreationOptions::Update);
                }
            } else if (type == "bpf") {
                if (auto bpf = yang::child(entry, "bpf", kModule))
                    unlinkChildren(*bpf, "hook-statistics");
                for (const auto& hook : hooks) {
                    auto stats = graph.bpfGetStats(name, hook.hook);
                    if (!stats)
                        continue;
                    const std::string base = "bpf/hook-statistics[hook='"
                        + hook.hook + "']";
                    update(entry, base + "/recv-frames",
                        std::to_string(stats->recvFrames));
                    update(entry, base + "/recv-octets",
                        std::to_string(stats->recvOctets));
                    update(entry, base + "/recv-match-frames",
                        std::to_string(stats->recvMatchFrames));
                    update(entry, base + "/recv-match-octets",
                        std::to_string(stats->recvMatchOctets));
                    update(entry, base + "/xmit-frames",
                        std::to_string(stats->xmitFrames));
                    update(entry, base + "/xmit-octets",
                        std::to_string(stats->xmitOctets));
                }
            } else if (type == "one2many") {
                if (auto container2 = yang::child(entry, "one2many", kModule))
                    unlinkChildren(*container2, "link-statistics");
                for (const auto& hook : hooks) {
                    auto link = one2manyLinkNumber(hook.hook);
                    if (!link)
                        continue;
                    auto stats = graph.one2manyGetLinkStats(name, *link);
                    if (!stats)
                        continue;
                    const std::string base = "one2many/link-statistics[link='"
                        + std::to_string(*link) + "']";
                    update(entry, base + "/recv-octets",
                        std::to_string(stats->recvOctets));
                    update(entry, base + "/recv-packets",
                        std::to_string(stats->recvPackets));
                    update(entry, base + "/xmit-octets",
                        std::to_string(stats->xmitOctets));
                    update(entry, base + "/xmit-packets",
                        std::to_string(stats->xmitPackets));
                    update(entry, base + "/memory-failures",
                        std::to_string(stats->memoryFailures));
                }
            } else if (type == "tee") {
                if (auto tee = yang::child(entry, "tee", kModule))
                    unlinkChildren(*tee, "hook-statistics");
                if (auto stats = graph.teeGetStats(name)) {
                    const std::pair<const char*,
                        const kernel::NetgraphTeeHookStats&>
                        perHook[] = {
                            { "right", stats->right },
                            { "left", stats->left },
                            { "right2left", stats->right2left },
                            { "left2right", stats->left2right },
                        };
                    for (const auto& [hook, hookStats] : perHook) {
                        const std::string base = std::string(
                                                     "tee/hook-statistics[hook='")
                            + hook + "']";
                        update(entry, base + "/in-octets",
                            std::to_string(hookStats.inOctets));
                        update(entry, base + "/in-frames",
                            std::to_string(hookStats.inFrames));
                        update(entry, base + "/out-octets",
                            std::to_string(hookStats.outOctets));
                        update(entry, base + "/out-frames",
                            std::to_string(hookStats.outFrames));
                    }
                }
            } else if (type == "eiface") {
                if (auto eiface = yang::child(entry, "eiface", kModule))
                    unlinkChildren(*eiface, "link-address");
                if (auto state = graph.eifaceState(name)) {
                    update(entry, "eiface/interface-name",
                        state->interfaceName);
                    for (const auto& address : state->linkAddresses)
                        entry.newPath("eiface/link-address", address);
                }
            } else if (type == "ppp") {
                const auto fillStats = [&entry](const std::string& base,
                                           const kernel::NetgraphPppLinkStats& st) {
                    update(entry, base + "/xmit-frames",
                        std::to_string(st.xmitFrames));
                    update(entry, base + "/xmit-octets",
                        std::to_string(st.xmitOctets));
                    update(entry, base + "/recv-frames",
                        std::to_string(st.recvFrames));
                    update(entry, base + "/recv-octets",
                        std::to_string(st.recvOctets));
                    update(entry, base + "/bad-protocols",
                        std::to_string(st.badProtos));
                    update(entry, base + "/runts", std::to_string(st.runts));
                    update(entry, base + "/duplicate-fragments",
                        std::to_string(st.dupFragments));
                    update(entry, base + "/dropped-fragments",
                        std::to_string(st.dropFragments));
                };
                if (auto stats = graph.pppGetLinkStats(name, 0xffff))
                    fillStats("ppp/bundle-statistics", *stats);
                {
                    auto ppp = yang::child(entry, "ppp", kModule);
                    for (auto link : ppp ? yang::children(*ppp, "link", kModule)
                                         : std::vector<libyang::DataNode> {}) {
                        const auto index = yang::u32(link, "index", kModule)
                                               .value_or(0);
                        if (auto stats = graph.pppGetLinkStats(name,
                                static_cast<std::uint16_t>(index)))
                            fillStats("ppp/link[index='"
                                    + std::to_string(index) + "']",
                                *stats);
                    }
                    // Every connected link<N>, configured or not:
                    // a multilink bundle's links are negotiated,
                    // not all present as config entries.
                    if (ppp)
                        unlinkChildren(*ppp, "link-statistics");
                    for (const auto& hook : hooks) {
                        if (!hook.hook.starts_with("link"))
                            continue;
                        std::uint32_t index = 0;
                        try {
                            std::size_t used = 0;
                            index = static_cast<std::uint32_t>(
                                std::stoul(hook.hook.substr(4), &used));
                            if (used != hook.hook.size() - 4 || index > 15)
                                continue;
                        } catch (...) {
                            continue;
                        }
                        if (auto stats = graph.pppGetLinkStats(name,
                                static_cast<std::uint16_t>(index)))
                            fillStats("ppp/link-statistics[index='"
                                    + std::to_string(index) + "']",
                                *stats);
                    }
                    if (auto sessionNode = ppp ? yang::child(*ppp, "session",
                                                     kModule)
                                               : std::nullopt) {
                        unlinkChildren(*sessionNode, "state");
                        const std::string socketPath = yang::value(
                            *sessionNode, "daemon-socket", kModule)
                            .value_or("/var/run/stelleri-ppp/control.sock");
                        auto reply = m_backend.pppDaemon
                            ? m_backend.pppDaemon(socketPath, "STATUS",
                                  { { "node", name } })
                            : Result<kernel::PppDaemonReply>(
                                  std::unexpected(Error {
                                      "no daemon backend" }));
                        if (!reply) {
                            update(entry,
                                "ppp/session/state/daemon-reachable",
                                "false");
                            update(entry, "ppp/session/state/error",
                                reply.error().message);
                        } else {
                            update(entry,
                                "ppp/session/state/daemon-reachable",
                                "true");
                            const std::pair<const char*, const char*>
                                stateLeaves[] = {
                                    { "bypass_node", "bypass-node" },
                                    { "phase", "phase" },
                                    { "lcp_state", "lcp-state" },
                                    { "auth_state", "auth-state" },
                                    { "ipcp_state", "ipcp-state" },
                                    { "ipv6cp_state", "ipv6cp-state" },
                                    { "ccp_state", "ccp-state" },
                                    { "negotiated_mru",
                                        "negotiated-mru" },
                                    { "negotiated_mrru",
                                        "negotiated-mrru" },
                                    { "peer_name", "peer-name" },
                                    { "local_address", "local-address" },
                                    { "peer_address", "peer-address" },
                                    { "primary_dns", "primary-dns" },
                                    { "secondary_dns", "secondary-dns" },
                                    { "local_interface_id",
                                        "local-interface-id" },
                                    { "peer_interface_id",
                                        "peer-interface-id" },
                                    { "compression", "compression" },
                                    { "multilink_bundle",
                                        "multilink-bundle" },
                                    { "links_up", "links-up" },
                                    { "last_error", "last-error" },
                                };
                            for (const auto& [field, leaf] : stateLeaves) {
                                if (auto value = reply->field(field))
                                    update(entry,
                                        std::string("ppp/session/state/")
                                            + leaf,
                                        *value);
                            }
                        }
                    }
                }
            } else if (type == "pptpgre") {
                if (auto stats = graph.pptpgreGetStats(name)) {
                    const std::pair<const char*, std::uint32_t> leaves[] = {
                        { "xmit-packets", stats->xmitPackets },
                        { "xmit-octets", stats->xmitOctets },
                        { "xmit-lone-acks", stats->xmitLoneAcks },
                        { "xmit-drops", stats->xmitDrops },
                        { "xmit-too-big", stats->xmitTooBig },
                        { "recv-packets", stats->recvPackets },
                        { "recv-octets", stats->recvOctets },
                        { "recv-runts", stats->recvRunts },
                        { "recv-bad-gre", stats->recvBadGre },
                        { "recv-bad-acks", stats->recvBadAcks },
                        { "recv-bad-cid", stats->recvBadCid },
                        { "recv-out-of-order", stats->recvOutOfOrder },
                        { "recv-duplicates", stats->recvDuplicates },
                        { "recv-lone-acks", stats->recvLoneAcks },
                        { "recv-ack-timeouts", stats->recvAckTimeouts },
                        { "memory-failures", stats->memoryFailures },
                        { "recv-reorder-overflow",
                            stats->recvReorderOverflow },
                        { "recv-reorder-timeouts",
                            stats->recvReorderTimeouts },
                    };
                    for (const auto& [leaf, value] : leaves)
                        update(entry,
                            std::string("pptpgre/statistics/") + leaf,
                            std::to_string(value));
                }
            } else if (type == "l2tp") {
                if (auto stats = graph.l2tpGetStats(name)) {
                    const std::pair<const char*, std::uint32_t> leaves[] = {
                        { "xmit-packets", stats->xmitPackets },
                        { "xmit-octets", stats->xmitOctets },
                        { "xmit-zlbs", stats->xmitZlbs },
                        { "xmit-drops", stats->xmitDrops },
                        { "xmit-too-big", stats->xmitTooBig },
                        { "xmit-invalid", stats->xmitInvalid },
                        { "xmit-data-too-big", stats->xmitDataTooBig },
                        { "xmit-retransmits", stats->xmitRetransmits },
                        { "recv-packets", stats->recvPackets },
                        { "recv-octets", stats->recvOctets },
                        { "recv-runts", stats->recvRunts },
                        { "recv-invalid", stats->recvInvalid },
                        { "recv-wrong-tunnel", stats->recvWrongTunnel },
                        { "recv-unknown-sid", stats->recvUnknownSid },
                        { "recv-bad-acks", stats->recvBadAcks },
                        { "recv-out-of-order", stats->recvOutOfOrder },
                        { "recv-duplicates", stats->recvDuplicates },
                        { "recv-data-drops", stats->recvDataDrops },
                        { "recv-zlbs", stats->recvZlbs },
                        { "memory-failures", stats->memoryFailures },
                    };
                    for (const auto& [leaf, value] : leaves)
                        update(entry, std::string("l2tp/statistics/") + leaf,
                            std::to_string(value));
                }
                if (auto l2tp = yang::child(entry, "l2tp", kModule)) {
                    for (auto sess : yang::children(*l2tp, "session",
                             kModule)) {
                        const auto sid = yang::u32(sess, "session-id",
                                             kModule)
                                             .value_or(0);
                        auto stats = graph.l2tpGetSessionStats(name,
                            static_cast<std::uint16_t>(sid));
                        if (!stats)
                            continue;
                        const std::string base = "l2tp/session[session-id='"
                            + std::to_string(sid) + "']";
                        update(entry, base + "/xmit-packets",
                            std::to_string(stats->xmitPackets));
                        update(entry, base + "/xmit-octets",
                            std::to_string(stats->xmitOctets));
                        update(entry, base + "/recv-packets",
                            std::to_string(stats->recvPackets));
                        update(entry, base + "/recv-octets",
                            std::to_string(stats->recvOctets));
                    }
                }
                // Every connected session_<id %04x> hook, configured
                // or not (daemon-negotiated sessions have no config
                // entry); see session-statistics in the YANG.
                if (auto l2tp = yang::child(entry, "l2tp", kModule))
                    unlinkChildren(*l2tp, "session-statistics");
                for (const auto& hook : hooks) {
                    if (!hook.hook.starts_with("session_"))
                        continue;
                    std::uint32_t sid = 0;
                    try {
                        std::size_t used = 0;
                        sid = static_cast<std::uint32_t>(std::stoul(
                            hook.hook.substr(8), &used, 16));
                        if (used != hook.hook.size() - 8 || sid > 0xffff)
                            continue;
                    } catch (...) {
                        continue;
                    }
                    auto stats = graph.l2tpGetSessionStats(name,
                        static_cast<std::uint16_t>(sid));
                    if (!stats)
                        continue;
                    const std::string base = "l2tp/session-statistics[session-id='"
                        + std::to_string(sid) + "']";
                    update(entry, base + "/xmit-packets",
                        std::to_string(stats->xmitPackets));
                    update(entry, base + "/xmit-octets",
                        std::to_string(stats->xmitOctets));
                    update(entry, base + "/recv-packets",
                        std::to_string(stats->recvPackets));
                    update(entry, base + "/recv-octets",
                        std::to_string(stats->recvOctets));
                }
            } else if (type == "cisco") {
                if (auto stats = graph.ciscoGetStats(name)) {
                    update(entry, "cisco/seq-retries",
                        std::to_string(stats->seqRetries));
                    update(entry, "cisco/keepalive-period",
                        std::to_string(stats->keepAlivePeriodSec));
                }
            } else if (type == "atm") {
                if (auto state = graph.atmState(name)) {
                    update(entry, "atm/interface-name", state->interfaceName);
                    update(entry, "atm/pcr", std::to_string(state->pcr));
                    update(entry, "atm/vpi-bits",
                        std::to_string(state->vpiBits));
                    update(entry, "atm/vci-bits",
                        std::to_string(state->vciBits));
                    update(entry, "atm/max-vpcs",
                        std::to_string(state->maxVpcs));
                    update(entry, "atm/max-vccs",
                        std::to_string(state->maxVccs));
                }
                if (auto stats = graph.atmGetStats(name)) {
                    update(entry, "atm/statistics/in-packets",
                        std::to_string(stats->inPackets));
                    update(entry, "atm/statistics/in-errors",
                        std::to_string(stats->inErrors));
                    update(entry, "atm/statistics/out-packets",
                        std::to_string(stats->outPackets));
                    update(entry, "atm/statistics/out-errors",
                        std::to_string(stats->outErrors));
                }
                if (auto atm = yang::child(entry, "atm", kModule))
                    unlinkChildren(*atm, "vcc");
                if (auto vccs = graph.atmGetVccs(name)) {
                    for (const auto& vcc : *vccs) {
                        const std::string base = "atm/vcc[vpi='"
                            + std::to_string(vcc.vpi) + "'][vci='"
                            + std::to_string(vcc.vci) + "']";
                        for (const auto& flag : vcc.flags)
                            entry.newPath(base + "/flags", flag);
                        update(entry, base + "/receive-mtu",
                            std::to_string(vcc.receiveMtu));
                        update(entry, base + "/transmit-mtu",
                            std::to_string(vcc.transmitMtu));
                        if (!vcc.aal.empty())
                            update(entry, base + "/aal", vcc.aal);
                        if (!vcc.traffic.empty())
                            update(entry, base + "/traffic", vcc.traffic);
                        const std::pair<const char*, std::uint32_t>
                            params[] = {
                                { "pcr", vcc.params.pcr },
                                { "scr", vcc.params.scr },
                                { "mbs", vcc.params.mbs },
                                { "mcr", vcc.params.mcr },
                                { "icr", vcc.params.icr },
                                { "tbe", vcc.params.tbe },
                                { "nrm", vcc.params.nrm },
                                { "trm", vcc.params.trm },
                                { "cdf", vcc.params.cdf },
                            };
                        for (const auto& [leaf, value] : params)
                            update(entry, base + "/" + leaf,
                                std::to_string(value));
                    }
                }
            } else if (type == "etf") {
                if (auto stats = graph.etfGetStats(name)) {
                    update(entry, "etf/statistics/packets-in",
                        std::to_string(stats->packetsIn));
                    update(entry, "etf/statistics/packets-out",
                        std::to_string(stats->packetsOut));
                }
            } else if (type == "hole") {
                if (auto hole = yang::child(entry, "hole", kModule))
                    unlinkChildren(*hole, "hook-statistics");
                for (const auto& hook : hooks) {
                    auto stats = graph.holeGetStats(name, hook.hook);
                    if (!stats)
                        continue;
                    const std::string base = "hole/hook-statistics[hook='"
                        + hook.hook + "']";
                    update(entry, base + "/frames",
                        std::to_string(stats->frames));
                    update(entry, base + "/octets",
                        std::to_string(stats->octets));
                }
            } else if (type == "pipe") {
                if (auto stats = graph.pipeGetStats(name)) {
                    const std::pair<const char*,
                        const kernel::NetgraphPipeHookStats&>
                        perDirection[] = {
                            { "downstream", stats->downstream },
                            { "upstream", stats->upstream },
                        };
                    for (const auto& [direction, hookStats] :
                         perDirection) {
                        const std::string base = std::string(
                                                     "pipe/statistics/")
                            + direction;
                        update(entry, base + "/fwd-octets",
                            std::to_string(hookStats.fwdOctets));
                        update(entry, base + "/fwd-frames",
                            std::to_string(hookStats.fwdFrames));
                        update(entry, base + "/in-disc-octets",
                            std::to_string(hookStats.inDiscOctets));
                        update(entry, base + "/in-disc-frames",
                            std::to_string(hookStats.inDiscFrames));
                        update(entry, base + "/out-disc-octets",
                            std::to_string(hookStats.outDiscOctets));
                        update(entry, base + "/out-disc-frames",
                            std::to_string(hookStats.outDiscFrames));
                    }
                }
            } else if (type == "tcpmss") {
                if (auto tcpmss = yang::child(entry, "tcpmss", kModule)) {
                    for (auto hookEntry : yang::children(*tcpmss, "hook",
                             kModule)) {
                        const std::string inHook = yang::value(hookEntry,
                            "in-hook", kModule)
                            .value_or("");
                        auto stats = graph.tcpmssGetStats(name, inHook);
                        if (!stats)
                            continue;
                        const std::string base = "tcpmss/hook[in-hook='"
                            + inHook + "']";
                        update(entry, base + "/octets",
                            std::to_string(stats->octets));
                        update(entry, base + "/packets",
                            std::to_string(stats->packets));
                        update(entry, base + "/syn-packets",
                            std::to_string(stats->synPackets));
                        update(entry, base + "/fixed-packets",
                            std::to_string(stats->fixedPackets));
                        update(entry, base + "/max-mss-state",
                            std::to_string(stats->maxMss));
                    }
                }
            }
        }
        };
        for (auto each : netgraphContainers(root))
            populate(each);
        return {};
    } catch (const std::exception& e) {
        return fail(std::string("cannot add stelleri-netgraph state: ")
            + e.what());
    }
}

} // namespace stelleri

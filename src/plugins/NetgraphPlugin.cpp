#include "plugins/NetgraphPlugin.hpp"

#include "core/YangUtils.hpp"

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

private:
    kernel::NetgraphSocket m_socket;
};

// ---- Desired graph parsed from the datastore -------------------------

struct DesiredNode {
    std::string name;
    std::string type;
    bool managed = true;
    bool manageHooks = true;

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

    bool operator==(const DesiredConnection&) const = default;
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

DesiredGraph parseGraph(const std::optional<libyang::DataNode>& root)
{
    DesiredGraph graph;
    auto container = yang::subtree(root, kRootPath);
    if (!container)
        return graph;
    for (auto entry : yang::children(*container, "node", kModule)) {
        DesiredNode node;
        node.name = yang::value(entry, "name", kModule).value_or("");
        node.type = yang::value(entry, "type", kModule).value_or("");
        node.managed = yang::boolean(entry, "managed", kModule).value_or(true);
        node.manageHooks = yang::boolean(entry, "manage-hooks", kModule)
                               .value_or(node.managed);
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
                    // YANG range-checks the leaf; a value that does
                    // not parse cannot come from a validated tree.
                }
            }
        }
        graph.nodes.emplace(node.name, std::move(node));
    }
    for (auto entry : yang::children(*container, "connection", kModule)) {
        graph.connections.push_back(
            { yang::value(entry, "node", kModule).value_or(""),
                yang::value(entry, "hook", kModule).value_or(""),
                yang::value(entry, "peer-node", kModule).value_or(""),
                yang::value(entry, "peer-hook", kModule).value_or("") });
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
                continue;
            }
            if (!kernel::netgraphCreatable(node.type)
                && existing == kernel.end())
                return fail("netgraph node '" + name + "' of type '" + node.type
                    + "' cannot be created on demand (ether nodes are "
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
            return applyPppoeSessions(*previous);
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
            if (typeChanged || ksocketChanged) {
                if (auto result = shutdownManaged(name,
                        typeChanged ? "type changed"
                                    : "ksocket parameters changed");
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
        Result<> result = shutdownRemovedAndReplaced();
        if (result)
            result = createMissing();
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
            }
        }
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
}

std::vector<std::string> NetgraphPlugin::roots() const
{
    return { kRootPath };
}

Result<> NetgraphPlugin::apply(const std::optional<libyang::DataNode>& candidate,
    const std::optional<libyang::DataNode>& running)
{
    const DesiredGraph desired = parseGraph(candidate);
    const DesiredGraph previous = parseGraph(running);
    if (desired.nodes.empty() && desired.connections.empty()
        && previous.nodes.empty() && previous.connections.empty())
        return {};
    auto session = m_backend.open();
    if (!session)
        return std::unexpected(session.error());
    Reconciler reconciler { **session, desired, previous, {}, {}, {}, {} };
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

        // Netgraph being unavailable (module not loaded) is state,
        // not a failure of the whole operational datastore: report
        // available=false with the error and empty lists rather
        // than inventing a graph.
        update(*container, "available", boolText(!unavailable));
        unlinkChildren(*container, "error");
        if (unavailable)
            update(*container, "error", *unavailable);

        // The state container is config-false throughout, so it is
        // rebuilt wholesale each time.
        unlinkChildren(*container, "state");
        if (!unavailable) {
            for (const auto& node : nodes) {
                const std::string base = "state/node[id='"
                    + std::to_string(node.id) + "']";
                update(*container, base + "/name", node.name);
                update(*container, base + "/type", node.type);
                update(*container, base + "/hook-count",
                    std::to_string(node.hooks));
                auto hooks = hooksById.find(node.id);
                if (hooks == hooksById.end())
                    continue;
                for (const auto& hook : hooks->second) {
                    const std::string hookBase = base + "/hook[name='"
                        + hook.hook + "']";
                    update(*container, hookBase + "/peer-node", hook.peer.name);
                    update(*container, hookBase + "/peer-hook", hook.peerHook);
                    update(*container, hookBase + "/peer-id",
                        std::to_string(hook.peer.id));
                    update(*container, hookBase + "/peer-type", hook.peer.type);
                }
            }
            for (const auto& type : types) {
                const std::string base = "state/type[name='" + type.name + "']";
                update(*container, base + "/hook-count",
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
        for (auto entry : yang::children(*container, "node", kModule)) {
            const std::string name = yang::value(entry, "name", kModule)
                                         .value_or("");
            const std::string type = yang::value(entry, "type", kModule)
                                         .value_or("");
            auto found = byName.find(name);
            const bool present = !unavailable && found != byName.end();
            update(entry, "present", boolText(present));
            unlinkChildren(entry, "id");
            unlinkChildren(entry, "hook-count");
            if (!present || !session)
                continue;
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
            } else if (type == "iface" || type == "eiface") {
                if (auto state = graph.ifaceState(name)) {
                    const std::string prefix = type == "iface" ? "iface/" : "";
                    if (!prefix.empty()) {
                        entry.newPath(prefix + "interface-name",
                            state->interfaceName,
                            libyang::CreationOptions::Update);
                        entry.newPath(prefix + "interface-index",
                            std::to_string(state->interfaceIndex),
                            libyang::CreationOptions::Update);
                    }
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
            }
        }
        return {};
    } catch (const std::exception& e) {
        return fail(std::string("cannot add stelleri-netgraph state: ")
            + e.what());
    }
}

} // namespace stelleri

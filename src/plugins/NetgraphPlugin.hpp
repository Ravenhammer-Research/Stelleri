#pragma once

#include "core/Plugin.hpp"
#include "kernel/Netgraph.hpp"

#include <libyang-cpp/DataNode.hpp>

#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace stelleri {

/// One netgraph control session: the operations the plugin needs,
/// at node-name level. The real implementation wraps one
/// kernel::NetgraphSocket (creation must happen on a single socket:
/// the temporary hook a node is created through belongs to that
/// socket's node). Tests substitute a fake graph.
class NetgraphSession {
public:
    virtual ~NetgraphSession() = default;

    virtual Result<std::vector<kernel::NetgraphNodeInfo>> listNodes() = 0;
    virtual Result<std::vector<kernel::NetgraphTypeInfo>> listTypes() = 0;
    virtual Result<kernel::NetgraphHookList> listHooks(
        const kernel::NetgraphNodeInfo& node) = 0;

    /// Create a node of `type`, name it `name`, and disconnect the
    /// temporary control hook used to create it. `creationHook` is
    /// the hook on the new node the creating NGM_MKPEER connects
    /// through; it is free again when this returns.
    virtual Result<> createNode(const std::string& name, const std::string& type,
        const std::string& creationHook) = 0;
    virtual Result<> shutdownNode(const std::string& name) = 0;
    virtual Result<> connect(const std::string& node, const std::string& hook,
        const std::string& peerNode, const std::string& peerHook) = 0;
    virtual Result<> disconnect(const std::string& node,
        const std::string& hook) = 0;

    // Typed node parameters. The default implementations fail, so a
    // test fake only implements what its scenario exercises; the
    // real session implements all of them.
    virtual Result<kernel::NetgraphEtherState> etherState(const std::string& name);
    virtual Result<> etherSetPromiscuous(const std::string& name, bool value);
    virtual Result<> etherSetAutoSource(const std::string& name, bool value);
    virtual Result<> etherSetAddress(const std::string& name,
        const std::string& mac);
    virtual Result<> etherAddMulticast(const std::string& name,
        const std::string& mac);
    virtual Result<> etherDeleteMulticast(const std::string& name,
        const std::string& mac);
    virtual Result<kernel::NetgraphIfaceState> ifaceState(const std::string& name);
    virtual Result<> ifaceSetPointToPoint(const std::string& name,
        bool pointToPoint);
    virtual Result<kernel::NetgraphBridgeConfig> bridgeGetConfig(
        const std::string& name);
    virtual Result<> bridgeSetConfig(const std::string& name,
        const kernel::NetgraphBridgeConfig& config);
    virtual Result<> bridgeSetPersistent(const std::string& name, bool persistent);
    virtual Result<std::vector<kernel::NetgraphBridgeHost>> bridgeGetTable(
        const std::string& name);
    virtual Result<kernel::NetgraphBridgeLinkStats> bridgeGetLinkStats(
        const std::string& name, std::uint32_t link);
    virtual Result<std::vector<kernel::NetgraphVlanFilter>> vlanGetTable(
        const std::string& name);
    virtual Result<> vlanAddFilter(const std::string& name,
        const kernel::NetgraphVlanFilter& filter);
    virtual Result<> vlanDeleteFilter(const std::string& name,
        const kernel::NetgraphVlanFilter& filter);
    virtual Result<std::uint32_t> vlanGetEncap(const std::string& name);
    virtual Result<> vlanSetEncap(const std::string& name, std::uint32_t flags);
    virtual Result<std::string> pppoeGetMode(const std::string& name);
    virtual Result<> pppoeSetMode(const std::string& name,
        const std::string& mode);
    virtual Result<> pppoeSetAddress(const std::string& name,
        const std::string& mac);
    virtual Result<kernel::NetgraphPppoeStatus> pppoeGetStatus(
        const std::string& name);
    virtual Result<> pppoeSession(const std::string& name,
        kernel::NetgraphPppoeRole role, const std::string& hook,
        const std::string& serviceName);
    virtual Result<> socketSetLinger(const std::string& name, bool linger);
    virtual Result<> ksocketBind(const std::string& name,
        const kernel::NetgraphSocketAddress& address);
    virtual Result<> ksocketConnect(const std::string& name,
        const kernel::NetgraphSocketAddress& address);
    virtual Result<> ksocketListen(const std::string& name,
        std::uint32_t backlog);
    virtual Result<std::optional<kernel::NetgraphSocketAddress>> ksocketGetName(
        const std::string& name, bool peer);
    virtual Result<> bpfSetProgram(const std::string& name,
        const kernel::NetgraphBpfProgram& program);
    virtual Result<kernel::NetgraphBpfProgram> bpfGetProgram(
        const std::string& name, const std::string& hook);
    virtual Result<kernel::NetgraphBpfHookStats> bpfGetStats(
        const std::string& name, const std::string& hook);
    virtual Result<kernel::NetgraphOne2manyConfig> one2manyGetConfig(
        const std::string& name);
    virtual Result<> one2manySetConfig(const std::string& name,
        const kernel::NetgraphOne2manyConfig& config);
    virtual Result<kernel::NetgraphOne2manyLinkStats> one2manyGetLinkStats(
        const std::string& name, std::int32_t link);
    virtual Result<kernel::NetgraphTeeStats> teeGetStats(const std::string& name);

    virtual Result<kernel::NetgraphEifaceState> eifaceState(
        const std::string& name);
    virtual Result<> eifaceSetAddress(const std::string& name,
        const std::string& mac);
    virtual Result<kernel::NetgraphPppConfig> pppGetConfig(
        const std::string& name);
    virtual Result<> pppSetConfig(const std::string& name,
        const kernel::NetgraphPppConfig& config);
    virtual Result<kernel::NetgraphPppLinkStats> pppGetLinkStats(
        const std::string& name, std::uint16_t link);
    virtual Result<kernel::NetgraphPptpgreConfig> pptpgreGetConfig(
        const std::string& name, std::uint16_t cid);
    virtual Result<> pptpgreSetConfig(const std::string& name,
        const kernel::NetgraphPptpgreConfig& config);
    virtual Result<kernel::NetgraphPptpgreStats> pptpgreGetStats(
        const std::string& name);
    virtual Result<kernel::NetgraphL2tpConfig> l2tpGetConfig(
        const std::string& name);
    virtual Result<> l2tpSetConfig(const std::string& name,
        const kernel::NetgraphL2tpConfig& config);
    virtual Result<kernel::NetgraphL2tpSessionConfig> l2tpGetSessionConfig(
        const std::string& name, std::uint16_t sessionId);
    virtual Result<> l2tpSetSessionConfig(const std::string& name,
        const kernel::NetgraphL2tpSessionConfig& config);
    virtual Result<kernel::NetgraphL2tpStats> l2tpGetStats(
        const std::string& name);
    virtual Result<kernel::NetgraphL2tpSessionStats> l2tpGetSessionStats(
        const std::string& name, std::uint16_t sessionId);
    virtual Result<kernel::NetgraphCiscoConfig> ciscoGetConfig(
        const std::string& name);
    virtual Result<> ciscoSetConfig(const std::string& name,
        const kernel::NetgraphCiscoConfig& config);
    virtual Result<kernel::NetgraphCiscoStats> ciscoGetStats(
        const std::string& name);
    virtual Result<> etfSetFilter(const std::string& name,
        const kernel::NetgraphEtfFilter& filter);
    virtual Result<kernel::NetgraphEtfStats> etfGetStats(
        const std::string& name);
    virtual Result<> hubSetPersistent(const std::string& name);
    virtual Result<kernel::NetgraphHoleHookStats> holeGetStats(
        const std::string& name, const std::string& hook);
    virtual Result<> l2tpSetSeq(const std::string& name,
        const kernel::NetgraphL2tpSeqConfig& config);
    virtual Result<kernel::NetgraphAtmState> atmState(const std::string& name);
    virtual Result<> atmCpcsInit(const std::string& name,
        const kernel::NetgraphAtmCpcsConfig& config);
    virtual Result<> atmCpcsTerm(const std::string& name,
        const std::string& hook);
    virtual Result<std::vector<kernel::NetgraphAtmVcc>> atmGetVccs(
        const std::string& name);
    virtual Result<kernel::NetgraphAtmStats> atmGetStats(
        const std::string& name);
    virtual Result<kernel::NetgraphPipeConfig> pipeGetConfig(
        const std::string& name);
    virtual Result<> pipeSetConfig(const std::string& name,
        const kernel::NetgraphPipeConfig& config);
    virtual Result<kernel::NetgraphPipeStats> pipeGetStats(
        const std::string& name);
    virtual Result<> tcpmssSetConfig(const std::string& name,
        const kernel::NetgraphTcpmssConfig& config);
    virtual Result<kernel::NetgraphTcpmssHookStats> tcpmssGetStats(
        const std::string& name, const std::string& hook);
};

/// Reconciles every stelleri-netgraph:netgraph container -- the
/// top-level one and any schema-mounted under a network instance
/// (vrf-root/vsi-root/vv-root) -- with the one global kernel graph.
/// Mounted and top-level entries are merged; the same node name or
/// hook endpoint configured in two places is a commit error, since
/// kernel names/hooks are global and two mounts must not fight
/// over one node. Operational state is populated into each
/// container present in the operational tree.
///
/// The datastore is the configuration: candidate/commit/rollback,
/// NACM and subscriptions apply to netgraph exactly as to every
/// other domain, and shrike reaches the graph only through NETCONF
/// to stellerid. There is no netgraph client in the client library
/// and no ngctl anywhere.
///
/// Reconciliation (see the YANG module for the managed/manage-hooks
/// semantics): snapshot the kernel graph, validate the whole
/// desired graph against it before mutating anything, then shut
/// down removed/replaced managed nodes, create missing managed
/// nodes, disconnect undesired hooks on managed-hook nodes, apply
/// typed parameters, and connect missing edges. Every mutation
/// records its inverse in a journal; a failure anywhere runs the
/// journal backwards (best effort, rollback errors are reported in
/// the failure) and aborts the commit, so the running datastore and
/// -- as far as the kernel allows -- the graph stay as they were.
/// Parameters with no kernel getter (iface point-to-point, socket
/// linger, bridge persistent, pppoe enaddr, ether multicast
/// membership, ksocket bind/connect/listen, eiface enaddr, etf
/// filters, hub persistent) cannot be journaled to
/// their previous value; they are applied on change and a rollback
/// leaves them at the new value, which the failure message does not
/// hide. A managed ksocket whose socket parameters change is shut
/// down and recreated, because bind/connect/listen are one-way.
class NetgraphPlugin : public Plugin {
public:
    struct Backend {
        /// Open one control session. Injectable so unit tests use a
        /// fake graph and never touch the host's netgraph.
        std::function<Result<std::unique_ptr<NetgraphSession>>()> open;
        /// One PPP bypass-daemon request (STELLERI-PPP/1 over the
        /// daemon's UNIX socket). Injectable for the same reason;
        /// the real one is kernel::pppDaemonRequest. There is no
        /// config-file fallback when the socket is absent.
        std::function<Result<kernel::PppDaemonReply>(
            const std::string& socketPath, const std::string& verb,
            const std::vector<kernel::PppDaemonField>& fields)>
            pppDaemon;
    };

    explicit NetgraphPlugin(Backend backend = {});

    std::string name() const override { return "netgraph"; }
    std::vector<std::string> roots() const override;
    Result<> apply(const std::optional<libyang::DataNode>& candidate,
        const std::optional<libyang::DataNode>& running) override;
    Result<> provideOperational(std::optional<libyang::DataNode>& root,
        libyang::Context& ctx) override;

private:
    Backend m_backend;
};

} // namespace stelleri

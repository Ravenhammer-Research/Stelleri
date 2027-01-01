#pragma once

#include <cstdint>
#include <optional>
#include <format>
#include <string>
#include <vector>

namespace stelleri::client {

  /// Netgraph state as read from stellerid over NETCONF
  /// (/stelleri-netgraph:netgraph operational data). The client
  /// library has no netgraph socket and never talks to the kernel:
  /// the datastore is the only view, exactly like every other domain.

  struct NetgraphHookState {
    std::string name;
    std::string peerNode; // empty when the far end is unnamed
    std::string peerHook;
    std::uint32_t peerId{0};
    std::string peerType;
  };

  /// One kernel node from operational state, including unnamed and
  /// unmanaged nodes.
  struct NetgraphNodeState {
    std::uint32_t id{0};
    std::string name; // empty when unnamed
    std::string type;
    std::uint32_t hookCount{0};
    std::vector<NetgraphHookState> hooks;
  };

  struct NetgraphTypeState {
    std::string name;
    std::uint32_t hookCount{0};
  };

  /// One configured node entry merged with its operational presence.
  struct NetgraphConfiguredNode {
    std::string name;
    std::string type;
    bool managed{true};
    std::optional<bool> manageHooks;
    std::string description;
    std::string interface; // ietf-interfaces entry, when referenced
    bool present{false};
    std::optional<std::uint32_t> id;
    std::optional<std::uint32_t> hookCount;
    // PPP bypass-daemon session state (ppp/session/state), when
    // the node has a session. Empty when none is configured.
    std::optional<bool> pppDaemonReachable;
    std::string pppSessionPhase;
    std::string pppSessionError;
    std::string pppBypassNode;
    std::string pppLocalAddress;
    std::string pppPeerAddress;
    std::string pppPrimaryDns;
    std::string pppSecondaryDns;
    std::string pppCompression;
    std::string pppMultilinkBundle;
    std::optional<std::uint32_t> pppLinksUp;
  };

  struct NetgraphConnection {
    std::string node;
    std::string hook;
    std::string peerNode;
    std::string peerHook;
  };

  struct NetgraphState {
    bool available{false};
    std::string error; // why not, when available is false
    std::vector<NetgraphConfiguredNode> configured;
    std::vector<NetgraphConnection> connections;
    std::vector<NetgraphNodeState> nodes;
    std::vector<NetgraphTypeState> types;
  };

  struct NetgraphVlanFilterEdit {
    std::uint16_t vid{0};
    std::string hook;
    std::optional<std::uint8_t> pcp;
    std::optional<std::uint8_t> cfi;
    bool remove{false};
  };

  struct NetgraphPppoeSessionEdit {
    std::string hook;
    std::string role; // client | listen | offer
    std::optional<std::string> serviceName;
    bool remove{false};
  };

  struct NetgraphBpfInstructionEdit {
    std::uint32_t index{0};
    std::uint16_t code{0};
    std::optional<std::uint8_t> jt;
    std::optional<std::uint8_t> jf;
    std::optional<std::uint32_t> k;
  };

  struct NetgraphBpfProgramEdit {
    std::string hook;
    std::optional<std::string> matchHook;
    std::optional<std::string> notMatchHook;
    std::vector<NetgraphBpfInstructionEdit> instructions;
    bool remove{false};
  };

  /// One netgraph change: either a node edit (name set, peerNode
  /// empty) or a connection edit (node/hook/peerNode/peerHook all
  /// set). With `remove`, the node entry (shutting a managed node
  /// down on commit) or the connection (disconnecting the hooks) is
  /// deleted. Unset fields are not touched; `removeFields` names
  /// node-relative leaf paths to delete (e.g. "bridge/loop-timeout",
  /// "managed", "ether/multicast-address" with the value in
  /// `removeValues` at the same position for leaf-lists).
  /// One node-relative leaf merge (e.g.
  /// "ppp/session/lcp/mru" = "1492", "atm/cpcs[hook='vcc0']/vpi" =
  /// "0"). Covers typed containers without a dedicated field above;
  /// an unset value creates a presence container/entry. Paths are
  /// validated relative YANG paths -- never absolute, never a
  /// module prefix -- so a caller cannot escape the node entry.
  struct NetgraphLeafEdit {
    std::string path;
    std::optional<std::string> value;
  };

  struct NetgraphEdit {
    std::string name;
    std::optional<std::string> type;
    std::optional<bool> managed;
    std::optional<bool> manageHooks;
    std::optional<std::string> description;
    std::optional<std::string> interface;
    bool remove{false};
    std::vector<std::string> removeFields;
    std::vector<std::string> removeValues;

    // Connection edit (all four set).
    std::string hook;
    std::string peerNode;
    std::string peerHook;

    // Typed node parameters.
    std::optional<bool> etherPromiscuous;
    std::optional<bool> etherAutoSource;
    std::optional<std::string> etherAddress;
    std::vector<std::string> etherMulticast;
    std::optional<bool> ifacePointToPoint;
    std::optional<std::uint32_t> bridgeDebugLevel;
    std::optional<std::uint32_t> bridgeLoopTimeout;
    std::optional<std::uint32_t> bridgeMaxStaleness;
    std::optional<std::uint32_t> bridgeMinStableAge;
    std::optional<bool> bridgePersistent;
    std::optional<bool> vlanEncapFromFilter;
    std::optional<bool> vlanEncapFromNomatch;
    std::vector<NetgraphVlanFilterEdit> vlanFilters;
    std::optional<std::string> pppoeMode; // standard | three-com
    std::optional<std::string> pppoeAddress;
    std::vector<NetgraphPppoeSessionEdit> pppoeSessions;
    std::optional<bool> socketLinger;
    std::optional<std::uint32_t> ksocketFamily;
    std::optional<std::uint32_t> ksocketType;
    std::optional<std::uint32_t> ksocketProtocol;
    std::optional<std::string> ksocketBindAddress;
    std::optional<std::uint32_t> ksocketBindPort;
    std::optional<std::string> ksocketConnectAddress;
    std::optional<std::uint32_t> ksocketConnectPort;
    std::optional<std::uint32_t> ksocketListenBacklog;
    std::vector<NetgraphBpfProgramEdit> bpfPrograms;
    std::optional<std::string> one2manyTransmitAlgorithm;
    std::optional<std::string> one2manyFailureAlgorithm;
    std::vector<std::uint32_t> one2manyEnabledLinks;
    std::vector<NetgraphLeafEdit> leafEdits;
  };

} // namespace stelleri::client

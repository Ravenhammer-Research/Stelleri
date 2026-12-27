#pragma once

#include "core/Error.hpp"

#include <libyang-cpp/Context.hpp>

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace libnetconf::client {
class Session;
}

namespace stelleri::client {

/// Interface state as reported by the instance.
struct Interface {
    std::string name;
    std::string type;
    std::string operStatus;
    std::string physAddress;
    std::uint32_t ifIndex{0};
    std::uint64_t speed{0};
    std::string media;
    std::string networkInstance;
    bool managed{true};
    // "address/prefix-length" for every IPv4 and IPv6 address.
    std::vector<std::string> addresses;
    std::string mediaActive;
    std::vector<std::string> mediaSupported;
    std::vector<std::string> capabilitiesEnabled;
    std::vector<std::string> capabilitiesSupported;
    std::uint64_t inOctets{0};
    std::uint64_t outOctets{0};
    std::uint64_t inPackets{0};
    std::uint64_t outPackets{0};
    std::uint64_t inMulticast{0};
    std::uint64_t outMulticast{0};
    std::uint64_t inErrors{0};
    std::uint64_t outErrors{0};
    std::uint64_t inDrops{0};
    std::uint64_t outDrops{0};
};

/// One kernel route from the instance's operational data.
struct Route {
    std::uint32_t fib{0};
    std::string family;
    std::string destination;
    std::uint8_t prefixLength{0};
    std::string gateway;
    std::string interface;
    std::uint32_t flags{0};
};

/// A network instance from the running configuration.
struct NetworkInstance {
    std::string name;
    std::uint32_t fib{0};
};

/// A neighbor entry from interface operational/config data.
struct Neighbor {
    std::string interface;
    std::string family;
    std::string ip;
    std::string linkLayerAddress;
};

/// An ACL summary from the running configuration.
struct Acl {
    std::string name;
    std::string type;
    std::optional<std::uint16_t> ipfwSet;
    std::vector<std::string> aces;
};

/// A change to one interface in the running configuration.
struct InterfaceEdit {
    std::string name;
    std::optional<std::string> type; // iana-if-type identity, e.g. "l2vlan"
    std::optional<std::string> description;
    std::optional<bool> enabled;
    std::optional<std::uint32_t> mtu;
    std::optional<std::string> media;
    std::vector<std::string> mediaOptions;
    std::vector<std::string> capabilities;
    std::optional<std::string> networkInstance;
    std::optional<bool> managed;
    std::optional<std::string> cloneType; // FreeBSD clone driver, e.g. "vlan"
    std::optional<std::string> parentInterface; // required for vlan clones
    std::optional<std::uint32_t> vlanId; // required for vlan clones, 1..4094
    bool remove = false;
};

/// A change to the LLDP configuration. With `interfaceName` set the edit
/// applies to that interface (`interfaceEnabled`); otherwise it applies to
/// the global leaves. With `remove`, the named leaves are deleted instead
/// of set.
struct LldpEdit {
    std::optional<bool> enabled;
    std::optional<std::string> systemName;
    std::optional<std::string> systemDescription;
    std::optional<std::uint32_t> helloTimer;
    std::optional<std::uint32_t> ttl;
    std::optional<std::string> interfaceName;
    std::optional<bool> interfaceEnabled;
    bool remove{false};
};

/// A change to one interface address (ietf-ip).
struct AddressEdit {
    std::string interface;
    std::string family; // "ipv4" or "ipv6"
    std::string ip;
    std::uint32_t prefixLength{0};
    bool remove{false};
};

/// A change to one static route (ietf-routing static protocol).
/// Either a next-hop (`gateway` and/or `outgoingInterface`) or a
/// `specialNextHop` ("blackhole", "unreachable", or "prohibit") is set.
struct StaticRouteEdit {
    std::string protocolName{"static1"};
    std::string family{"ipv4"}; // "ipv4" or "ipv6"
    std::string destinationPrefix;
    std::optional<std::string> gateway;
    std::optional<std::string> outgoingInterface;
    std::optional<std::string> specialNextHop;
    bool remove{false};
};

/// A change to one network instance. `rootType` is one of
/// "fib-root", "vrf-root", "vsi-root", or "vv-root" (only consulted when
/// creating a new entry; creating an empty vrf/vsi/vv mount point is
/// currently rejected by server validation).
struct NetworkInstanceEdit {
    std::string name;
    std::optional<std::uint32_t> fib;
    std::optional<std::uint16_t> firewallSet;
    std::optional<bool> enabled;
    std::string rootType{"fib-root"};
    bool remove{false};
};

/// A change to one neighbor entry.
struct NeighborEdit {
    std::string interface;
    std::string family; // "ipv4" or "ipv6"
    std::string ip;
    std::optional<std::string> linkLayerAddress;
    bool remove{false};
};

/// One ACE in an ACL edit. `forwarding` is "accept", "drop", or "reject".
struct AceEdit {
    std::string name;
    std::string family{"ipv4"}; // "ipv4" or "ipv6"
    std::optional<std::uint16_t> protocol;
    std::optional<std::string> sourceNetwork;
    std::optional<std::string> destinationNetwork;
    std::optional<std::string> forwarding;
};

/// A change to one ACL (global, under /ietf-access-control-list:acls).
/// With `remove`, the ACL entry is deleted instead of set.
struct AclEdit {
    std::string name;
    std::optional<std::string> type; // e.g. "ipv4-acl-type"
    std::optional<std::uint16_t> ipfwSet;
    std::vector<AceEdit> aces;
    bool remove{false};
};

/// Per-interface LLDP operational state.
struct LldpInterfaceState {
    std::string name;
    bool enabled{false};
};

/// One LLDP neighbor from operational state.
struct LldpNeighbor {
    std::string interface;
    std::string id;
    std::string portId;
    std::string portDescription;
    std::string chassisId;
    std::string systemName;
    std::string systemDescription;
    std::uint32_t ttl{0};
    std::uint32_t age{0};
};

/// Global LLDP operational state. `available` is false when the instance
/// reports no LLDP state (for example, when lldpd is not running).
struct LldpState {
    bool available{false};
    bool enabled{false};
    std::uint32_t helloTimer{0};
    std::uint32_t ttl{0};
    std::string systemName;
    std::string systemDescription;
    std::vector<LldpInterfaceState> interfaces;
};

/// One leaf of the running configuration, flattened.
struct ConfigEntry {
    std::string path;
    std::string value;
};

/// NETCONF client session to a Stelleri instance over its UNIX socket.
class NetconfSession {
public:
    NetconfSession(const NetconfSession&) = delete;
    NetconfSession& operator=(const NetconfSession&) = delete;
    NetconfSession(NetconfSession&& other) noexcept;
    NetconfSession& operator=(NetconfSession&& other) noexcept;
    ~NetconfSession();

    /// Connects to a Stelleri instance over its UNIX socket. `yangDir` sets
    /// the client-side module search path (needed to parse NETCONF replies).
    static Result<NetconfSession> connectUnix(const std::string& path,
        const std::string& yangDir = {});

    /// Connects to a Stelleri instance over DTLS-over-SCTP with mutual
    /// certificates. `password` (optional) is sent inside the DTLS tunnel
    /// and verified with PAM when the server configures a PAM service.
    static Result<NetconfSession> connectSctpDtls(const std::string& host, std::uint16_t port,
        const std::string& certPath, const std::string& keyPath, const std::string& caPath,
        const std::string& yangDir = {}, const std::string& username = {}, const std::string& password = {});

    /// Parse host:port (or [ipv6]:port) target string.
    static Result<std::pair<std::string, std::uint16_t>> parseHostPort(const std::string& target);

    /// Interfaces from the operational datastore.
    Result<std::vector<Interface>> interfaces();
    /// Kernel routes from the operational datastore.
    Result<std::vector<Route>> routes();
    /// Network instances and their FIBs from the running configuration.
    Result<std::vector<NetworkInstance>> networkInstances();
    /// Neighbor entries from interface data.
    Result<std::vector<Neighbor>> neighbors();
    /// ACLs from the running configuration.
    Result<std::vector<Acl>> acls();
    /// LLDP operational state from the operational datastore.
    Result<LldpState> lldpState();
    /// LLDP neighbors from the operational datastore.
    Result<std::vector<LldpNeighbor>> lldpNeighbors();
    /// The running configuration as flattened leaf entries.
    Result<std::vector<ConfigEntry>> runningConfig();
    /// The running configuration serialized as XML.
    Result<std::string> runningConfigXml();
    /// Applies interface changes (description, enabled, mtu) through the
    /// candidate datastore and commits them.
    Result<> applyInterfaceEdits(const std::vector<InterfaceEdit>& edits);
    /// Applies LLDP configuration changes through the candidate datastore
    /// and commits them.
    Result<> applyLldpEdits(const std::vector<LldpEdit>& edits);
    /// Applies neighbor changes through the candidate datastore and commits them.
    Result<> applyNeighborEdits(const std::vector<NeighborEdit>& edits);
    /// Applies address changes through the candidate datastore and commits them.
    Result<> applyAddressEdits(const std::vector<AddressEdit>& edits);
    /// Applies static-route changes through the candidate datastore and commits them.
    Result<> applyStaticRouteEdits(const std::vector<StaticRouteEdit>& edits);
    /// Applies network-instance changes through the candidate datastore and commits them.
    Result<> applyNetworkInstanceEdits(const std::vector<NetworkInstanceEdit>& edits);
    /// Applies ACL changes through the candidate datastore and commits them.
    Result<> applyAclEdits(const std::vector<AclEdit>& edits);
    /// Copies one datastore to another (running/candidate/startup).
    Result<> copyConfig(const std::string& source, const std::string& target);
    /// Discards uncommitted candidate changes.
    Result<> discard();

private:
    explicit NetconfSession(std::unique_ptr<libnetconf::client::Session> session,
        std::optional<libyang::Context> context = std::nullopt);

    /// Sends one edit forest to the candidate datastore and commits it.
    Result<> applyEditForest(const std::vector<libyang::DataNode>& trees);

    // Declared before the session so it is destroyed after it: the session
    // keeps a raw ly_ctx pointer into this context.
    std::optional<libyang::Context> context_;
    std::unique_ptr<libnetconf::client::Session> session_;
};

} // namespace stelleri::client

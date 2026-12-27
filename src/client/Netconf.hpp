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

struct nc_session;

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

/// One route from the operational ietf-routing RIBs
/// (/ietf-routing:routing/ribs/rib/routes/route, including RIBs mounted
/// below a network-instance root). `fib` is stelleri-routing:fib on the
/// RIB (or the owning network instance's fib), `flags` is
/// stelleri-routing:flags on the route.
struct Route {
    std::uint32_t fib{0};
    std::string family; // "ipv4" or "ipv6"
    std::string destination;
    std::uint8_t prefixLength{0};
    std::string destinationPrefix; // "destination/prefix-length"
    std::string gateway; // first next-hop address, when present
    std::string interface; // first outgoing interface, when present
    std::uint32_t flags{0};
    std::string networkInstance; // owning instance, empty for the global RIBs
    std::string rib;
    std::string addressFamily; // identity, e.g. "ietf-ipv4-unicast-routing:ipv4-unicast"
    std::string sourceProtocol;
    std::optional<std::uint32_t> routePreference;
    std::string specialNextHop; // blackhole/unreachable/prohibit/receive, when present
    std::vector<std::string> nextHops; // every next-hop address / interface
};

/// A network instance from the operational datastore
/// (/ietf-network-instance:network-instances/network-instance).
struct NetworkInstance {
    std::string name;
    std::uint32_t fib{0}; // stelleri-network-instance:fib
    bool enabled{true};
    std::string description;
    std::string rootType; // fib-root/vrf-root/vsi-root/vv-root, when present
    std::optional<std::uint16_t> firewallSet; // stelleri-ipfw:firewall-set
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
    std::optional<std::uint16_t> ipfwSet; // stelleri-ipfw:ipfw-set
    std::vector<std::string> aces; // ACE names, in list order
    // One flattened "name family protocol source destination forwarding"
    // summary per ACE (absent fields are "-").
    std::vector<std::string> aceSummaries;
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
    // Leaf names to delete instead of set: description, enabled, mtu,
    // media, network-instance, managed, clone-type, parent-interface,
    // vlan-id. Whole-entry deletion is `remove`.
    std::vector<std::string> removeFields;
    std::vector<std::string> removeMediaOptions;
    std::vector<std::string> removeCapabilities;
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
    std::optional<std::string> networkInstance; // stelleri-routing:network-instance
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
    // Leaf names to delete instead of set: fib, firewall-set, enabled.
    std::vector<std::string> removeFields;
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
    // stelleri-ipfw action leaves, mutually exclusive with each other in
    // the schema choice; at most one may be set.
    std::optional<std::uint16_t> natInstance;
    std::optional<std::uint16_t> pipe;
    std::optional<std::uint16_t> queue;
    bool remove{false}; // delete this ACE entry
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

/// DTLS-over-SCTP client options. Plain SCTP does not exist: the
/// certificate, key and CA paths are mandatory and validated before any
/// connection attempt. There is no SSH transport. `host` is verified
/// against the server certificate (SAN/CN), the client certificate must
/// name `username`, and the preamble inside the tunnel is always a
/// username line followed by a password line (empty when none).
struct DtlsSctpOptions {
    std::string host;
    std::uint16_t port{0};
    std::string certPath;
    std::string keyPath;
    std::string caPath;
    std::string yangDir;
    std::string username; // defaults to the current user
    std::string password; // optional, sent inside the DTLS tunnel (PAM)
};

/// Yang-push update trigger (ietf-yang-push). Periods are centiseconds,
/// as in the schema.
struct YangPushTrigger {
    enum class Kind { None, Periodic, OnChange };
    Kind kind{Kind::None};
    std::optional<std::uint32_t> periodCentiseconds; // periodic, mandatory there
    std::optional<std::string> anchorTime; // periodic
    std::optional<std::uint32_t> dampeningPeriodCentiseconds; // on-change
    std::optional<bool> syncOnStart; // on-change, establish only
    std::vector<std::string> excludedChanges; // on-change, establish only
};

/// One RFC 8639 establish/modify-subscription request, with the RFC 8641
/// yang-push datastore target. Exactly one of `stream` / `datastore` is
/// set. Subtree filters are anydata in the schema and are deliberately
/// not offered here: use an XPath filter or a named filter, never an
/// XML string.
struct SubscriptionRequest {
    std::optional<std::string> stream; // stream target, e.g. "NETCONF"
    std::optional<std::string> replayStartTime; // stream target, establish only
    std::optional<std::string> streamFilterName;
    std::optional<std::string> streamXpathFilter;
    std::optional<std::string> datastore; // identity, e.g. "operational"
    std::optional<std::string> selectionFilterRef;
    std::optional<std::string> datastoreXpathFilter;
    YangPushTrigger trigger; // datastore target only
    std::optional<std::string> stopTime;
    std::optional<std::string> encoding; // establish only, e.g. "encode-xml"
    std::optional<std::uint8_t> dscp; // establish only
    std::optional<std::uint8_t> weighting; // establish only
    std::optional<std::uint32_t> dependency; // establish only
};

/// Result of a successful establish-subscription.
struct SubscriptionEstablished {
    std::uint32_t id{0};
    std::string replayStartTimeRevision;
};

/// One active subscription from the operational
/// /ietf-subscribed-notifications:subscriptions list.
struct SubscriptionInfo {
    std::uint32_t id{0};
    std::string stream;
    std::string datastore;
    std::string streamXpathFilter;
    std::string datastoreXpathFilter;
    std::string stopTime;
    std::string encoding;
    std::vector<ConfigEntry> entries; // every leaf of the entry, flattened
};

/// One yang-patch edit inside a push-change-update notification.
struct NotificationChange {
    std::string editId;
    std::string operation; // create/delete/insert/move/replace
    std::string target;
    std::vector<ConfigEntry> entries; // flattened leaves of the value anydata
};

/// One received notification as structured data. `entries` flattens every
/// term leaf (including anydata datastore-contents); `changes` carries
/// the structured yang-patch edits of a push-change-update.
struct Notification {
    std::string module;
    std::string name;
    std::string eventTime;
    std::optional<std::uint32_t> subscriptionId;
    std::string reason; // subscription-terminated/suspended identity
    bool incompleteUpdate{false};
    std::vector<ConfigEntry> entries;
    std::vector<NotificationChange> changes;
};

/// Client-side validation of a subscription request (no session needed).
/// `modify` rejects the establish-only fields the schema does not carry
/// on modify-subscription.
Result<> validateSubscriptionRequest(const SubscriptionRequest& request, bool modify);

/// Builds the establish/modify/delete-subscription RPC input as libyang
/// data nodes (never XML text). `id` is set for modify/delete.
Result<libyang::DataNode> buildSubscriptionRpc(libyang::Context& context,
    const std::string& rpcName, std::optional<std::uint32_t> id,
    const SubscriptionRequest& request);

/// Parses operational ietf-routing RIBs (global and network-instance
/// mounted) out of a data tree forest.
std::vector<Route> parseRoutes(const libyang::DataNode& data);
/// Parses operational network instances out of a data tree forest.
std::vector<NetworkInstance> parseNetworkInstances(const libyang::DataNode& data);
/// Parses one notification data tree into structured form.
Notification parseNotification(const libyang::DataNode& data, const std::string& eventTime = {});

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
    /// certificates. Plain SCTP is not supported and SSH never exists:
    /// missing certificate material is an error, not a fallback.
    static Result<NetconfSession> connectSctpDtls(const DtlsSctpOptions& options);
    static Result<NetconfSession> connectSctpDtls(const std::string& host, std::uint16_t port,
        const std::string& certPath, const std::string& keyPath, const std::string& caPath,
        const std::string& yangDir = {}, const std::string& username = {}, const std::string& password = {});

    /// Parse host:port (or [ipv6]:port) target string.
    static Result<std::pair<std::string, std::uint16_t>> parseHostPort(const std::string& target);

    /// Interfaces from the operational datastore.
    Result<std::vector<Interface>> interfaces();
    /// Routes from the operational ietf-routing RIBs.
    Result<std::vector<Route>> routes();
    /// Network instances from the operational datastore.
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
    /// RFC 8639 establish-subscription (stream or yang-push datastore).
    Result<SubscriptionEstablished> establishSubscription(const SubscriptionRequest& request);
    /// RFC 8639 modify-subscription.
    Result<> modifySubscription(std::uint32_t id, const SubscriptionRequest& request);
    /// RFC 8639 delete-subscription.
    Result<> deleteSubscription(std::uint32_t id);
    /// RFC 8641 resync-subscription (on-change subscriptions).
    Result<> resyncSubscription(std::uint32_t id);
    /// Active subscriptions from the operational datastore.
    Result<std::vector<SubscriptionInfo>> subscriptions();
    /// Waits up to `timeoutMs` for one notification (yang-push updates,
    /// subscription state, stream events). Empty result on timeout.
    Result<std::optional<Notification>> pollNotification(int timeoutMs);

private:
    explicit NetconfSession(std::unique_ptr<libnetconf::client::Session> session,
        std::optional<libyang::Context> context = std::nullopt,
        nc_session* rawSession = nullptr);

    /// Sends one generic RPC data tree and returns the reply output tree
    /// (empty when the reply carries no output). libnetconf2-cpp binds
    /// only the fixed NETCONF operations, so generic RPCs and
    /// notification reception use the C API in this one wrapper.
    Result<std::optional<libyang::DataNode>> sendRpc(const libyang::DataNode& rpc);

    /// Sends one edit forest to the candidate datastore and commits it.
    Result<> applyEditForest(const std::vector<libyang::DataNode>& trees);

    // Declared before the session so it is destroyed after it: the session
    // keeps a raw ly_ctx pointer into this context.
    std::optional<libyang::Context> context_;
    std::unique_ptr<libnetconf::client::Session> session_;
    // Non-owning: session_ owns the nc_session. Kept for the generic-RPC
    // and notification C-API wrapper above.
    nc_session* rawSession_{nullptr};
    // Notifications received while waiting for an RPC reply.
    std::vector<Notification> pendingNotifications_;
};

} // namespace stelleri::client

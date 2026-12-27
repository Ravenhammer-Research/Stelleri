#pragma once

#include "client/Wireless.hpp"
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
    // Type-specific / remaining leaves, for per-type tables.
    std::string description;
    std::string adminStatus;
    bool enabled{true};
    std::string cloneType;
    std::string parentInterface;
    std::optional<std::uint32_t> vlanId;
    std::vector<std::string> memberInterfaces;
    std::string laggProtocol;
    std::string tunnelSource;
    std::string tunnelDestination;
    std::vector<std::string> mediaOptions;
    std::vector<std::string> capabilities;
    // Every leaf below this interface in the operational tree as
    // (path, value): the standard-tree source for type-specific
    // columns (e.g. wireless SSID/channel/signal/mode/security
    // leaves, whatever module carries them).
    std::vector<std::pair<std::string, std::string>> entries;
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
    // Remaining configurable interface leaves (ietf-interfaces,
    // ietf-ip, ietf-network-instance, stelleri-interfaces).
    std::optional<bool> linkUpDownTrapEnable; // if-mib feature
    std::vector<std::string> memberInterfaces; // bridge/lagg members
    std::vector<std::string> removeMemberInterfaces;
    std::optional<std::string> laggProtocol;
    std::optional<std::string> tunnelSource;
    std::optional<std::string> tunnelDestination;
    std::optional<bool> ipv4Enabled;
    std::optional<bool> ipv4Forwarding;
    std::optional<bool> ipv6Enabled;
    std::optional<bool> ipv6Forwarding;
    std::optional<std::uint32_t> ipv6Mtu;
    std::optional<std::string> ipv4NetworkInstance; // ipv4 bind-ni-name
    std::optional<std::string> ipv6NetworkInstance; // ipv6 bind-ni-name
    std::optional<std::uint32_t> dupAddrDetectTransmits;
    std::optional<bool> autoconfCreateGlobalAddresses;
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
    // Remaining openconfig-lldp config leaves.
    std::optional<std::string> chassisId;
    std::optional<std::string> chassisIdType;
    std::optional<std::string> managementInterface;
    std::vector<std::string> suppressTlvAdvertisement;
    std::vector<std::string> removeSuppressTlvAdvertisement;
    std::optional<std::string> interfacePortDescription;
    std::vector<std::string> interfaceCustomTlvNames;
    std::vector<std::string> removeInterfaceCustomTlvNames;
    // Global custom TLVs: (name, type, oui, oui-subtype, value).
    struct CustomTlv {
        std::string name;
        std::optional<std::uint32_t> type;
        std::optional<std::string> oui;
        std::optional<std::uint32_t> ouiSubtype;
        std::optional<std::string> value;
        bool remove{false};
    };
    std::vector<CustomTlv> customTlvs;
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
    std::optional<std::string> description; // route description
    std::optional<std::string> protocolDescription;
    // next-hop-list case: (gateway, outgoing-interface) pairs; when
    // non-empty it replaces the simple/special next-hop.
    std::vector<std::pair<std::optional<std::string>, std::optional<std::string>>> nextHops;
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
    // Leaf names to delete instead of set: fib, firewall-set, enabled,
    // description.
    std::vector<std::string> removeFields;
    bool remove{false};
    std::optional<std::string> description;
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
    // Remaining ietf-access-control-list / ietf-packet-fields leaves.
    // Port fields are "lower-upper" ranges or "operator:port"
    // (operator: eq/neq/lt/gt) for the range-or-operator choice.
    std::optional<bool> logging;
    std::optional<std::string> ingressInterface;
    std::optional<std::string> egressInterface;
    std::optional<std::uint32_t> dscp;
    std::optional<std::uint32_t> ecn;
    std::optional<std::uint32_t> length;
    std::optional<std::uint32_t> ttl;
    std::optional<std::uint32_t> flowLabel; // ipv6
    std::optional<std::uint32_t> ihl; // ipv4
    std::optional<std::string> ipv4Flags; // bits value, e.g. "DF"
    std::optional<std::uint32_t> offset; // ipv4
    std::optional<std::uint32_t> identification; // ipv4
    std::string l4{"tcp"}; // tcp/udp/icmp container for the fields below
    std::optional<std::string> sourcePort;
    std::optional<std::string> destinationPort;
    std::optional<std::uint32_t> icmpType;
    std::optional<std::uint32_t> icmpCode;
    std::optional<std::uint32_t> icmpRestOfHeader;
    std::optional<std::uint32_t> tcpSequenceNumber;
    std::optional<std::uint32_t> tcpAcknowledgementNumber;
    std::optional<std::uint32_t> tcpDataOffset;
    std::optional<std::uint32_t> tcpReserved;
    std::optional<std::string> tcpFlags; // bits value
    std::optional<std::uint32_t> tcpWindowSize;
    std::optional<std::uint32_t> tcpUrgentPointer;
    std::optional<std::string> tcpOptions; // binary, base64
    std::optional<std::uint32_t> udpLength;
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

/// One leaf of the running configuration, flattened.
struct ConfigEntry {
    std::string path;
    std::string value;
};

/// ietf-system edit (features timezone-name + ntp; authentication,
/// radius and per-server ports are not advertised by the server).
struct SystemEdit {
    std::optional<std::string> contact;
    std::optional<std::string> hostname;
    std::optional<std::string> location;
    std::optional<std::string> timezoneName;
    std::optional<std::int32_t> timezoneUtcOffset; // minutes
    std::optional<bool> ntpEnabled;
    struct NtpServer {
        std::string name;
        std::optional<std::string> address;
        std::optional<std::string> associationType; // server/peer/pool
        std::optional<bool> iburst;
        std::optional<bool> prefer;
        bool remove{false};
    };
    std::vector<NtpServer> ntpServers;
    std::vector<std::string> dnsSearch;
    std::vector<std::string> removeDnsSearch;
    struct DnsServer {
        std::string name;
        std::optional<std::string> address;
        bool remove{false};
    };
    std::vector<DnsServer> dnsServers;
    std::optional<std::uint32_t> dnsTimeout;
    std::optional<std::uint32_t> dnsAttempts;
    // Leaf names to delete: contact, hostname, location, timezone-name,
    // timezone-utc-offset, ntp-enabled, dns-timeout, dns-attempts.
    std::vector<std::string> removeFields;
};

/// ietf-netconf-acm (NACM) edit.
struct NacmEdit {
    std::optional<bool> enableNacm;
    std::optional<std::string> readDefault; // permit/deny
    std::optional<std::string> writeDefault;
    std::optional<std::string> execDefault;
    std::optional<bool> enableExternalGroups;
    struct Group {
        std::string name;
        std::vector<std::string> userNames;
        std::vector<std::string> removeUserNames;
        bool remove{false};
    };
    std::vector<Group> groups;
    struct Rule {
        std::string name;
        std::optional<std::string> moduleName;
        // Exactly one of rpcName / notificationName / path.
        std::optional<std::string> rpcName;
        std::optional<std::string> notificationName;
        std::optional<std::string> path;
        std::optional<std::string> accessOperations; // bits, e.g. "read update"
        std::optional<std::string> action; // permit/deny
        std::optional<std::string> comment;
        bool remove{false};
    };
    struct RuleList {
        std::string name;
        std::vector<std::string> groups;
        std::vector<std::string> removeGroups;
        std::vector<Rule> rules;
        bool remove{false};
    };
    std::vector<RuleList> ruleLists;
    std::vector<std::string> removeFields; // the scalar leaves above
};

/// stelleri-ipfw NAT44 / dummynet object configuration.
struct IpfwEdit {
    struct Nat44Instance {
        std::uint16_t instance{0};
        std::optional<std::string> address; // alias choice
        std::optional<std::string> interface; // alias choice
        bool remove{false};
    };
    std::vector<Nat44Instance> nat44;
    struct Pipe {
        std::uint16_t pipe{0};
        std::optional<std::uint32_t> bandwidth;
        std::optional<std::uint32_t> delay;
        std::optional<std::uint64_t> burst;
        std::optional<std::uint32_t> queueSlots;
        std::optional<std::uint32_t> queueBytes;
        std::optional<std::string> packetLossRate; // decimal64 text
        std::optional<bool> noerror;
        std::vector<std::string> removeFields;
        bool remove{false};
    };
    std::vector<Pipe> pipes;
    struct Queue {
        std::uint16_t queue{0};
        std::optional<std::uint16_t> pipe;
        std::optional<std::uint32_t> weight;
        std::optional<std::uint32_t> queueSlots;
        std::optional<std::uint32_t> queueBytes;
        std::optional<std::uint32_t> buckets;
        std::vector<std::string> removeFields;
        bool remove{false};
    };
    std::vector<Queue> queues;
};

/// ACL attachment points (ietf-access-control-list
/// attachment-points/interface/{ingress,egress}/acl-sets/acl-set).
struct AclAttachmentEdit {
    std::string interface;
    std::string direction{"ingress"}; // ingress/egress
    std::string aclName;
    bool remove{false};
};

/// One generic structured edit: an absolute libyang data path (with
/// list keys, e.g.
/// "/ietf-system:system/hostname" or
/// "/ietf-interfaces:interfaces/interface[name='igb0']/description")
/// and the leaf value as text. This reaches every configurable leaf
/// of every implemented module -- including ietf-netconf-server /
/// stelleri-sctp-server endpoints, keystore/truststore, and any
/// future module (e.g. wireless) -- without XML text: the path and
/// value are turned into libyang data nodes, and the schema decides
/// whether the leaf exists and the value is valid. `operation` is
/// merge (default), replace, create, delete or remove (the
/// ietf-netconf operation metadata). For delete/remove of a leaf,
/// `value` may be omitted: the current running value is used as the
/// placeholder the edit tree needs. For a container/list entry,
/// omit `value` to create/delete the node itself.
struct LeafEdit {
    std::string path;
    std::optional<std::string> value;
    std::string operation{"merge"};
};

/// Client-side validation of generic leaf edits (no session needed).
Result<> validateLeafEdits(const std::vector<LeafEdit>& edits);
/// Builds the edit forest for generic leaf edits as libyang data
/// nodes (never XML text). Delete/remove edits without a value get
/// a placeholder from `current` (flattened running leaves) when the
/// path is present there.
Result<std::vector<libyang::DataNode>> buildLeafEditForest(libyang::Context& context,
    const std::vector<LeafEdit>& edits, const std::vector<ConfigEntry>& current = {});

/// ietf-netconf commit parameters (confirmed-commit feature).
struct CommitRequest {
    bool confirmed{false};
    std::optional<std::uint32_t> confirmTimeout; // seconds
    std::optional<std::string> persist;
    std::optional<std::string> persistId; // confirming commit / cancel
};
Result<> validateCommitRequest(const CommitRequest& request);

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
    /// Wireless association/scan state per interface, operational.
    Result<std::vector<WirelessState>> wirelessStates();
    /// Desired wireless networks from the running configuration
    /// (secrets are never read back into the client structs).
    Result<std::vector<WirelessNetwork>> wirelessNetworks();
    /// The running configuration as flattened leaf entries.
    Result<std::vector<ConfigEntry>> runningConfig();
    /// Applies interface changes through the candidate datastore.
    /// With `commit` (default) the candidate is committed right away;
    /// without it the edits stay in the candidate for an explicit
    /// commit()/validate()/discard() (confirmed-commit workflow).
    Result<> applyInterfaceEdits(const std::vector<InterfaceEdit>& edits, bool commit = true);
    Result<> applyLldpEdits(const std::vector<LldpEdit>& edits, bool commit = true);
    Result<> applyWirelessEdits(const std::vector<WirelessEdit>& edits, bool commit = true);
    Result<> applyNeighborEdits(const std::vector<NeighborEdit>& edits, bool commit = true);
    Result<> applyAddressEdits(const std::vector<AddressEdit>& edits, bool commit = true);
    Result<> applyStaticRouteEdits(const std::vector<StaticRouteEdit>& edits, bool commit = true);
    Result<> applyNetworkInstanceEdits(const std::vector<NetworkInstanceEdit>& edits,
        bool commit = true);
    Result<> applyAclEdits(const std::vector<AclEdit>& edits, bool commit = true);
    Result<> applySystemEdits(const std::vector<SystemEdit>& edits, bool commit = true);
    Result<> applyNacmEdits(const std::vector<NacmEdit>& edits, bool commit = true);
    Result<> applyIpfwEdits(const std::vector<IpfwEdit>& edits, bool commit = true);
    Result<> applyAclAttachmentEdits(const std::vector<AclAttachmentEdit>& edits,
        bool commit = true);
    /// Generic structured edits (edit-config to candidate, merge /
    /// test-then-set / stop-on-error: the only combination the
    /// server implements). Reaches every configurable leaf.
    Result<> applyLeafEdits(const std::vector<LeafEdit>& edits, bool commit = true);
    /// edit-config without committing (candidate workflow).
    Result<> editConfig(const std::vector<LeafEdit>& edits);
    /// NMDA edit-data to the candidate or operational datastore.
    Result<> editData(const std::string& datastore, const std::vector<LeafEdit>& edits);
    /// <get>: merged operational view, flattened. `withDefaults` is
    /// report-all/report-all-tagged/trim/explicit when set. XPath
    /// selection is getData()'s xpath-filter (the <get> filter
    /// element is anyxml; this client never assembles XML).
    Result<std::vector<ConfigEntry>> get(
        const std::optional<std::string>& withDefaults = std::nullopt);
    /// <get-config> from running/candidate/startup, flattened.
    Result<std::vector<ConfigEntry>> getConfig(const std::string& datastore,
        const std::optional<std::string>& withDefaults = std::nullopt);
    /// NMDA <get-data> from running/candidate/startup/operational
    /// (identity, qualified or not), with optional XPath filter,
    /// config-filter, origin filters, max-depth and with-defaults.
    Result<std::vector<ConfigEntry>> getData(const std::string& datastore,
        const std::optional<std::string>& xpathFilter = std::nullopt,
        const std::optional<std::string>& withDefaults = std::nullopt,
        const std::optional<bool>& configFilter = std::nullopt,
        const std::vector<std::string>& originFilter = {},
        const std::vector<std::string>& negatedOriginFilter = {},
        const std::optional<std::string>& maxDepth = std::nullopt,
        bool withOrigin = false);
    /// Any datastore as flattened leaves (candidate/startup/running
    /// via get-config, operational via get-data).
    Result<std::vector<ConfigEntry>> datastoreConfig(const std::string& datastore);
    /// Copies one datastore to another (running/candidate/startup).
    Result<> copyConfig(const std::string& source, const std::string& target);
    /// <delete-config> (startup only in RFC 6241; the server does
    /// not implement it yet and its error is reported as-is).
    Result<> deleteConfig(const std::string& target);
    Result<> lock(const std::string& target);
    Result<> unlock(const std::string& target);
    /// <commit>, optionally confirmed (see CommitRequest). A plain
    /// commit while a confirmed commit is pending confirms it.
    Result<> commit(const CommitRequest& request = {});
    Result<> cancelCommit(const std::optional<std::string>& persistId = std::nullopt);
    /// Discards uncommitted candidate changes.
    Result<> discard();
    /// <validate> of running/candidate/startup.
    Result<> validate(const std::string& source);
    Result<> killSession(std::uint32_t sessionId);
    /// <close-session>; the session is unusable afterwards.
    Result<> closeSession();
    /// ietf-netconf-monitoring get-schema; returns the schema text.
    Result<std::string> getSchema(const std::string& identifier,
        const std::optional<std::string>& version = std::nullopt,
        const std::optional<std::string>& format = std::nullopt);
    /// ietf-system set-current-datetime (refused by the server
    /// while NTP is configured).
    Result<> setCurrentDatetime(const std::string& datetime);
    /// ietf-system system-restart / system-shutdown. The server
    /// refuses both (PID 1 owns shutdown sequencing); the refusal
    /// is reported, never hidden.
    Result<> systemRestart();
    Result<> systemShutdown();
    /// RFC 8639 kill-subscription (another session's subscription).
    Result<> killSubscription(std::uint32_t id);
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

    /// Sends one edit forest to the candidate datastore; commits it
    /// unless `commit` is false (candidate workflow).
    Result<> applyEditForest(const std::vector<libyang::DataNode>& trees, bool commit = true);
    /// Sends one ietf-netconf RPC built from (path, value) leaves;
    /// a nullopt value creates the node itself (empty leaf/container).
    Result<std::optional<libyang::DataNode>> sendNetconfRpc(const std::string& module,
        const std::string& name,
        const std::vector<std::pair<std::string, std::optional<std::string>>>& leaves);
    Result<> sendNetconfRpcOk(const std::string& module, const std::string& name,
        const std::vector<std::pair<std::string, std::optional<std::string>>>& leaves);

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

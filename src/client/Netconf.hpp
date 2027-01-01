#pragma once

#include "client/Jail.hpp"
#include "client/Vm.hpp"
#include "client/Zfs.hpp"
#include "client/Lldp.hpp"
#include "client/Netgraph.hpp"
#include "client/Vnet.hpp"
#include "client/Wireless.hpp"
#include "core/Error.hpp"
#include "core/SchemaMount.hpp"

#include <libyang-cpp/Context.hpp>

#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <format>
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
    // stelleri-interfaces:bind-tunnel-ni-name (configured tunnel
    // outer network instance) and kernel-state/tunnel-fib (numeric
    // SIOCGTUNFIB value, present on gif/gre/vxlan/wg).
    std::string tunnelNetworkInstance;
    std::optional<std::uint32_t> tunnelFib;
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
    std::string
      addressFamily; // identity, e.g. "ietf-ipv4-unicast-routing:ipv4-unicast"
    std::string sourceProtocol;
    std::optional<std::uint32_t> routePreference;
    std::string
      specialNextHop; // blackhole/unreachable/prohibit/receive, when present
    std::vector<std::string> nextHops; // every next-hop address / interface
  };

  /// A network instance from the operational datastore
  /// (/ietf-network-instance:network-instances/network-instance).
  struct NetworkInstance {
    std::string name;
    std::uint32_t fib{0}; // stelleri-fib:fib
    bool enabled{true};
    std::string description;
    std::string rootType; // vrf-root/vsi-root/vv-root, when present
    std::optional<std::uint16_t> firewallSet; // stelleri-ipfw:firewall-set
  };

  /// A neighbor entry from interface operational/config data.
  struct Neighbor {
    std::string interface;
    std::string family;
    std::string ip;
    std::string linkLayerAddress;
  };

  /// One ACE from the running configuration, structured. The eth*
  /// fields are ietf-packet-fields acl-eth-header-fields under
  /// matches/eth (present in eth and mixed-eth-* ACLs); family is
  /// "ipv4"/"ipv6" when an IP match container is present, "eth" for
  /// an eth-only ACE, empty otherwise.
  struct Ace {
    std::string name;
    std::string family;
    std::string protocol;
    std::string sourceNetwork;
    std::string destinationNetwork;
    std::string forwarding;
    std::string ethSourceMac;
    std::string ethSourceMacMask;
    std::string ethDestinationMac;
    std::string ethDestinationMacMask;
    std::string ethertype; // enumeration name or decimal, as reported
  };

  /// An ACL summary from the running configuration.
  struct Acl {
    std::string name;
    std::string type;
    std::optional<std::uint16_t> ipfwSet; // stelleri-ipfw:ipfw-set
    std::vector<std::string> aces; // ACE names, in list order
    // One flattened "name family protocol source destination forwarding"
    // summary per ACE (absent fields are "-"); eth matches append
    // "eth <src-mac>[/mask] <dst-mac>[/mask] <ethertype>".
    std::vector<std::string> aceSummaries;
    std::vector<Ace> aceDetails; // structured, in list order
  };

  /// Keystore/truststore show structs (ietf-keystore / ietf-truststore,
  /// RFC 9642/9641, with ietf-crypto-types groupings). Secret material
  /// is deliberately not carried: no cleartext/encrypted key value,
  /// private key, or cert-data field exists here, only presence and
  /// format, so a show surface built on these cannot leak a secret.
  /// Public keys/certificates are likewise presence-only (they are
  /// large binary, and show tables need names/formats, not blobs).
  struct SymmetricKey {
    std::string name;
    std::string
      keyFormat; // identity, e.g. ietf-crypto-types:octet-string-key-format
    std::string keyType; // cleartext / hidden / encrypted / "" (none reported)
    std::string encryptedValueFormat; // encrypted only
    std::string encryptedBySymmetricKeyRef; // encrypted only
    std::string encryptedByAsymmetricKeyRef; // encrypted only
  };

  struct AsymmetricKey {
    std::string name;
    std::string publicKeyFormat;
    bool hasPublicKey{false};
    std::string privateKeyFormat;
    std::string privateKeyType; // cleartext / hidden / encrypted / ""
    std::string encryptedValueFormat; // encrypted private key only
    std::string encryptedBySymmetricKeyRef;
    std::string encryptedByAsymmetricKeyRef;
    std::vector<std::string> certificates; // certificate names only
  };

  struct Keystore {
    std::vector<SymmetricKey> symmetricKeys;
    std::vector<AsymmetricKey> asymmetricKeys;
  };

  struct TruststoreCertificate {
    std::string bag;
    std::string bagDescription;
    std::string name;
    bool hasCertData{false};
  };

  struct TruststorePublicKey {
    std::string bag;
    std::string bagDescription;
    std::string name;
    std::string publicKeyFormat;
    bool hasPublicKey{false};
  };

  struct Truststore {
    std::vector<TruststoreCertificate> certificates;
    std::vector<TruststorePublicKey> publicKeys;
  };

  /// Create/update/delete one symmetric key
  /// (/ietf-keystore:keystore/symmetric-keys/symmetric-key).
  /// Exactly one key type may be set: cleartextKey (base64 binary,
  /// requires keyFormat), hidden, or encryptedValue (base64, requires
  /// keyFormat + encryptedValueFormat + exactly one encrypted-by ref).
  /// keyFormat/encryptedValueFormat are ietf-crypto-types identities,
  /// qualified or not. With `remove` the entry is deleted.
  struct SymmetricKeyEdit {
    std::string name;
    std::optional<std::string> keyFormat;
    std::optional<std::string> cleartextKey;
    bool hidden{false};
    std::optional<std::string> encryptedValue;
    std::optional<std::string> encryptedValueFormat;
    std::optional<std::string> encryptedBySymmetricKeyRef;
    std::optional<std::string> encryptedByAsymmetricKeyRef;
    bool remove{false};
  };

  /// Create/update/delete one asymmetric key
  /// (/ietf-keystore:keystore/asymmetric-keys/asymmetric-key).
  /// publicKeyFormat+publicKey (base64) go together; the private key
  /// is exactly one of cleartextPrivateKey (base64, requires
  /// privateKeyFormat), hiddenPrivateKey, or encryptedPrivateKey
  /// (base64, requires privateKeyFormat + encryptedValueFormat +
  /// exactly one encrypted-by ref). Certificates carry base64
  /// cert-data; a certificate with `remove` is deleted.
  struct AsymmetricKeyEdit {
    std::string name;
    std::optional<std::string> publicKeyFormat;
    std::optional<std::string> publicKey;
    std::optional<std::string> privateKeyFormat;
    std::optional<std::string> cleartextPrivateKey;
    bool hiddenPrivateKey{false};
    std::optional<std::string> encryptedPrivateKey;
    std::optional<std::string> encryptedValueFormat;
    std::optional<std::string> encryptedBySymmetricKeyRef;
    std::optional<std::string> encryptedByAsymmetricKeyRef;
    struct Certificate {
      std::string name;
      std::optional<std::string> certData; // base64
      bool remove{false};
    };
    std::vector<Certificate> certificates;
    bool remove{false};
  };

  /// Create/update/delete one truststore certificate
  /// (/ietf-truststore:truststore/certificate-bags/certificate-bag/
  /// certificate; cert-data is mandatory in the schema, base64).
  /// With `name` empty the edit is bag-only (create the bag / set its
  /// description); with `removeBag` the whole bag is deleted, with
  /// `remove` just the named certificate.
  struct TruststoreCertificateEdit {
    std::string bag;
    std::optional<std::string> bagDescription;
    std::string name;
    std::optional<std::string> certData; // base64
    bool remove{false};
    bool removeBag{false};
  };

  /// Create/update/delete one truststore public key
  /// (/ietf-truststore:truststore/public-key-bags/public-key-bag/
  /// public-key; public-key-format + public-key are mandatory).
  /// Bag-only / removeBag semantics as TruststoreCertificateEdit.
  struct TruststorePublicKeyEdit {
    std::string bag;
    std::optional<std::string> bagDescription;
    std::string name;
    std::optional<std::string> publicKeyFormat;
    std::optional<std::string> publicKey; // base64
    bool remove{false};
    bool removeBag{false};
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
    // bind-tunnel-ni-name: network instance whose FIB is the tunnel
    // outer FIB (gif/gre/vxlan/wg); remove via removeFields
    // "tunnel-network-instance".
    std::optional<std::string> tunnelNetworkInstance;
    std::optional<bool> ipv4Enabled;
    std::optional<bool> ipv4Forwarding;
    std::optional<bool> ipv6Enabled;
    std::optional<bool> ipv6Forwarding;
    std::optional<std::uint32_t> ipv6Mtu;
    std::optional<std::string> ipv4NetworkInstance; // ipv4 bind-ni-name
    std::optional<std::string> ipv6NetworkInstance; // ipv6 bind-ni-name
    std::optional<std::uint32_t> dupAddrDetectTransmits;
    std::optional<bool> autoconfCreateGlobalAddresses;
    // Remaining ietf-ip ipv6/autoconf leaves. The server rejects
    // create-temporary-addresses and the temporary lifetimes
    // explicitly (global kernel settings on FreeBSD, not per-interface);
    // they are carried here so the rejection is the server's, with
    // its reason, not a silent client-side omission.
    std::optional<bool> autoconfCreateTemporaryAddresses;
    std::optional<std::uint32_t> temporaryValidLifetime;
    std::optional<std::uint32_t> temporaryPreferredLifetime;
    // Remaining stelleri-interfaces leaves by relative YANG path
    // (e.g. "promisc", "metric", "geneve/vni",
    // "bridge/member[name='em0']/ifpriority",
    // "carp[vhid='1']/advbase") with the leaf value as text. This
    // is how every ifconfig parameter the typed fields above do not
    // name is carried; the server validates path and value against
    // the YANG schema, so an unknown path is an error, never a
    // silent drop. localLeafLists is the leaf-list form
    // (e.g. "groups", "bridge/member[name='em0']/tagged",
    // "lagg/hash"); removeLocalLeaves maps a path to a placeholder
    // value that only has to parse (delete operation metadata is
    // what the server acts on).
    std::map<std::string, std::string> localLeaves;
    std::map<std::string, std::vector<std::string>> localLeafLists;
    std::map<std::string, std::string> removeLocalLeaves;
    std::map<std::string, std::vector<std::string>> removeLocalLeafLists;
  };

  /// Every FreeBSD clone driver stelleri can create an interface
  /// with, as (clone-type, ietf-interfaces:type identity) pairs:
  /// vlan, bridge, lagg, lo, epair, tap, tun, gif, gre, vxlan, geneve, wg,
  /// stf, ovpn, me, carp, disc, enc, pflog, pfsync, faith, ppp,
  /// sppp and wlan (a net80211 VAP, created through the
  /// stelleri-wireless parent-device/mode leaves rather than a bare
  /// SIOCIFCREATE2). This mirrors the kernel/plugin mapping
  /// (ianaTypeForCloneDriver); the server still checks the driver
  /// against SIOCGIFCLONERS at commit, so a driver whose kernel
  /// module is not loaded fails there with that reason.
  std::vector<std::pair<std::string, std::string>> interfaceCloneTypes();
  /// The type identity for a clone driver, or nullopt for a driver
  /// stelleri does not know (such a clone edit must carry an
  /// explicit InterfaceEdit::type).
  std::optional<std::string> cloneTypeIdentity(const std::string& cloneType);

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
    // stelleri-interfaces per-address augment leaves by name
    // (vhid, broadcast-address, destination-address, deprecated,
    // autoconf, anycast, prefer-source, eui64,
    // preferred-lifetime, valid-lifetime), value as text.
    std::map<std::string, std::string> localLeaves;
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
    std::optional<std::string>
      networkInstance; // stelleri-routing:network-instance
    bool remove{false};
    std::optional<std::string> description; // route description
    std::optional<std::string> protocolDescription;
    // next-hop-list case: (gateway, outgoing-interface) pairs; when
    // non-empty it replaces the simple/special next-hop.
    std::vector<
      std::pair<std::optional<std::string>, std::optional<std::string>>>
      nextHops;
  };

  /// A change to one network instance. `rootType` is one of the
  /// ietf-network-instance root types "vrf-root", "vsi-root", or
  /// "vv-root" (only consulted when creating a new entry). The FIB
  /// number is the stelleri-fib:fib leaf, not a root type.
  struct NetworkInstanceEdit {
    std::string name;
    std::optional<std::uint32_t> fib;
    std::optional<std::uint16_t> firewallSet;
    std::optional<bool> enabled;
    std::string rootType{"vrf-root"};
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
    // "ipv4"/"ipv6" select the matches/ipv4|ipv6 container; "eth"
    // is an eth-only ACE (no IP container). Mixed eth+IP ACEs keep
    // family ipv4/ipv6 and also set the eth* fields below; the ACL
    // type (eth-acl-type / mixed-eth-*-acl-type) is AclEdit::type.
    std::string family{"ipv4"};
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
    // ietf-packet-fields acl-eth-header-fields under matches/eth.
    // A mask without its address is rejected client-side (the
    // server rejects it too). ethertype is an ietf-ethertypes
    // enumeration name (ipv4/arp/lldp/...) or a decimal uint16.
    std::optional<std::string> ethSourceMac;
    std::optional<std::string> ethSourceMacMask;
    std::optional<std::string> ethDestinationMac;
    std::optional<std::string> ethDestinationMacMask;
    std::optional<std::string> ethertype;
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

  /// One module from the server's ietf-yang-library (operational
  /// datastore), as enumerated over NETCONF.
  struct SchemaModuleInfo {
    std::string name;
    std::string revision;
    std::string ns;
    std::vector<std::string> features;
    bool implemented{false};
  };

  /// One schema node of an implemented module, for schema-driven
  /// completion/typing in clients (shrike): the vocabulary comes
  /// from the server's enumerated YANG, not from hardcoded lists.
  /// `path` is the module-qualified schema path with choice/case
  /// flattened away; `values` carries the enumerable value set
  /// (enumeration items, boolean, identityref derived identities
  /// as module:name) when the type has one.
  struct SchemaNodeInfo {
    struct Pattern {
      std::string expr;
      bool inverted{false}; // invert-match
      bool posix{false}; // POSIX ERE, not XML Schema regex
    };

    std::string path;
    std::string parent; // parent schema path, empty at the top
    std::string name;
    std::string module;
    std::string
      kind; // container, list, leaf, leaf-list, anydata, rpc, action, notification
    bool config{true};
    bool mandatory{false};
    bool presence{false}; // presence container
    // True when this node's module differs from its parent's:
    // an augment (e.g. stelleri-fib:fib, bind-tunnel-ni-name).
    bool augment{false};
    std::string status; // current, deprecated or obsolete
    std::string description;
    std::string type; // leaf/leaf-list base type name, empty otherwise
    std::string units;
    std::string leafrefPath; // leafref target XPath, empty otherwise
    std::vector<std::string> values;
    std::vector<std::string> keys; // list key leaf names
    std::vector<std::string> defaults; // leaf/leaf-list default values
    // Numeric range / string+ binary length restrictions,
    // formatted "min..max" (or a single value), through unions
    // and leafrefs.
    std::vector<std::string> ranges;
    std::vector<std::string> lengths; // string/binary length, same format
    std::vector<Pattern> patterns;
    // list/leaf-list element bounds; maxElements nullopt is
    // unbounded.
    std::optional<std::uint32_t> minElements;
    std::optional<std::uint32_t> maxElements;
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
    // dnsSearch/dnsTimeout/dnsAttempts are refused by
    // applySystemEdits: they are stub-resolver (resolv.conf)
    // settings; stelleri's DNS servers are unbound root
    // forwarders, which have no equivalent. Kept in the struct
    // so callers get the explanation, not a silent drop.
    std::optional<std::uint32_t> dnsTimeout;
    std::optional<std::uint32_t> dnsAttempts;
    struct GpsDevice {
      std::string name;
      std::optional<std::string> path; // /dev/cuaU0 or gpsd URL
      bool remove{false};
    };
    std::vector<GpsDevice> gpsDevices;
    // Leaf names to delete: contact, hostname, location, timezone-name,
    // timezone-utc-offset, ntp-enabled, dns-timeout, dns-attempts.
    std::vector<std::string> removeFields;
  };

  /// ietf-system configuration as reported by the instance
  /// (/ietf-system:system). Absent leaves are empty / nullopt; `entries`
  /// flattens every leaf of the subtree for anything not named here.
  struct SystemConfig {
    std::string contact;
    std::string hostname;
    std::string location;
    std::string timezoneName;
    std::optional<std::int32_t> timezoneUtcOffset; // minutes
    std::optional<bool> ntpEnabled;
    struct NtpServer {
      std::string name;
      std::string address;
      std::string associationType; // server/peer/pool
      std::optional<bool> iburst;
      std::optional<bool> prefer;
    };
    std::vector<NtpServer> ntpServers;
    std::vector<std::string> dnsSearch;
    struct DnsServer {
      std::string name;
      std::string address;
    };
    std::vector<DnsServer> dnsServers;
    std::optional<std::uint32_t> dnsTimeout;
    std::optional<std::uint32_t> dnsAttempts;
    struct GpsDevice {
      std::string name;
      std::string path;
    };
    std::vector<GpsDevice> gpsDevices;
    std::vector<std::pair<std::string, std::string>> entries;
  };

  /// ietf-system operational state (/ietf-system:system-state).
  /// `available` is false when the instance reports no system-state.
  struct SystemState {
    bool available{false};
    std::string osName;
    std::string osRelease;
    std::string osVersion;
    std::string machine;
    std::string currentDatetime;
    std::string bootDatetime;
    /// stelleri-system GPS fix (gpsd TPV), absent fields empty.
    struct GpsFix {
      std::optional<std::uint32_t> fixMode; // 0 none, 1 no fix, 2 2D, 3 3D
      std::string device;
      std::string timestamp;
      std::string latitude; // decimal degrees, as reported
      std::string longitude;
      std::string height; // metres above WGS-84 ellipsoid
      std::string speed; // metres/second
      std::string track; // degrees true
    };
    std::optional<GpsFix> gpsFix;
    std::vector<std::pair<std::string, std::string>> entries;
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
  Result<std::vector<libyang::DataNode>> buildLeafEditForest(
    libyang::Context& context,
    const std::vector<LeafEdit>& edits,
    const std::vector<ConfigEntry>& current = {});

  /// The leaf edits a wireless edit expands to (stelleri-wireless leaves
  /// under the interface entry). Exposed so a wireless edit can join a
  /// batched edit forest instead of being sent on its own.
  Result<std::vector<LeafEdit>> wirelessLeafEdits(
    const std::vector<WirelessEdit>& edits);
  /// The leaf edits a parent-radio edit expands to
  /// (/stelleri-wireless:wireless/radio leaves).
  Result<std::vector<LeafEdit>> wirelessRadioLeafEdits(
    const std::vector<WirelessRadioEdit>& edits);
  /// The leaf edits a netgraph edit expands to
  /// (/stelleri-netgraph:netgraph node/connection leaves). Exposed so
  /// a netgraph edit can join a batched edit forest.
  Result<std::vector<LeafEdit>> netgraphLeafEdits(
    const std::vector<NetgraphEdit>& edits);
  /// The leaf edits vnet jail-binding / epair-pair edits expand to
  /// (/stelleri-vnet:vnet leaves). Exposed so they can join a
  /// batched edit forest.
  Result<std::vector<LeafEdit>> vnetLeafEdits(
    const std::vector<VnetJailEdit>& jailEdits,
    const std::vector<EpairPairEdit>& pairEdits);
  /// The leaf edits jail / VM / ZFS edits expand to
  /// (/stelleri-jail:jails, /stelleri-vm:virtual-machines,
  /// /stelleri-zfs:zfs leaves), validated against each domain's
  /// leaf allowlist. Exposed so they can join a batched edit
  /// forest (one commit creating a dataset, a jail on it, its
  /// vnet binding and a VM disk on a zvol).
  Result<std::vector<LeafEdit>> jailLeafEdits(
    const std::vector<JailEdit>& edits);
  Result<std::vector<LeafEdit>> vmLeafEdits(const std::vector<VmEdit>& edits);
  Result<std::vector<LeafEdit>> zfsLeafEdits(
    const std::vector<ZfsPoolEdit>& edits);

  /// One batched multi-domain edit: every domain's typed edits plus
  /// generic leaf edits, built into a single libyang edit forest and
  /// sent as ONE edit-config to the candidate, followed by ONE commit
  /// (NetconfSession::applyEditBatch). This is the atomic-commit unit:
  /// either the whole batch lands or (on failure with commit) the
  /// candidate is discarded and nothing is committed. Domains are
  /// built in the order listed here, so a delete and a recreate of the
  /// same entry in one batch is not expressible; split such work into
  /// two batches.
  struct EditBatch {
    std::vector<InterfaceEdit> interfaces;
    std::vector<AddressEdit> addresses;
    std::vector<NeighborEdit> neighbors;
    std::vector<StaticRouteEdit> staticRoutes;
    std::vector<NetworkInstanceEdit> networkInstances;
    std::vector<LldpEdit> lldp;
    std::vector<AclEdit> acls;
    std::vector<AclAttachmentEdit> aclAttachments;
    std::vector<WirelessEdit> wireless;
    std::vector<WirelessRadioEdit> wirelessRadios;
    std::vector<NetgraphEdit> netgraph;
    std::vector<VnetJailEdit> vnetJails;
    std::vector<EpairPairEdit> epairPairs;
    std::vector<JailEdit> jails;
    std::vector<VmEdit> virtualMachines;
    std::vector<ZfsPoolEdit> zfsPools;
    std::vector<SystemEdit> system;
    std::vector<NacmEdit> nacm;
    std::vector<IpfwEdit> ipfw;
    std::vector<SymmetricKeyEdit> symmetricKeys;
    std::vector<AsymmetricKeyEdit> asymmetricKeys;
    std::vector<TruststoreCertificateEdit> truststoreCertificates;
    std::vector<TruststorePublicKeyEdit> truststorePublicKeys;
    std::vector<LeafEdit> leaves;

    bool empty() const
    {
      return interfaces.empty() && addresses.empty() && neighbors.empty() &&
        staticRoutes.empty() && networkInstances.empty() && lldp.empty() &&
        acls.empty() && aclAttachments.empty() && wireless.empty() &&
        wirelessRadios.empty() && netgraph.empty() && vnetJails.empty() &&
        epairPairs.empty() && jails.empty() && virtualMachines.empty() &&
        zfsPools.empty() && system.empty() && nacm.empty() && ipfw.empty() &&
        symmetricKeys.empty() && asymmetricKeys.empty() &&
        truststoreCertificates.empty() && truststorePublicKeys.empty() &&
        leaves.empty();
    }
  };

  /// Builds the single edit forest for a whole EditBatch as libyang
  /// data nodes (never XML text): one tree per top-level node, every
  /// domain merged into it. `knownInterfaces` supplies the mandatory
  /// interface type leaf for interface/address/LLDP-interface edits
  /// (empty means the ethernet default for unknown names, as in the
  /// single-domain applies). `current` supplies placeholder values for
  /// leaf delete/remove edits without a value.
  Result<std::vector<libyang::DataNode>> buildEditBatchForest(
    libyang::Context& context,
    const EditBatch& batch,
    const std::vector<Interface>& knownInterfaces = {},
    const std::vector<ConfigEntry>& current = {});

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
    std::vector<std::string> managementAddresses;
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
    /// SCTP INIT stream counts. NETCONF runs on stream 0; extra
    /// streams are negotiated but carry no NETCONF traffic yet.
    std::uint16_t outboundStreams{10};
    std::uint16_t inboundStreams{10};
  };

  /// Yang-push update trigger (ietf-yang-push). Periods are centiseconds,
  /// as in the schema.
  struct YangPushTrigger {
    enum class Kind { None, Periodic, OnChange };
    Kind kind{Kind::None};
    std::optional<std::uint32_t>
      periodCentiseconds; // periodic, mandatory there
    std::optional<std::string> anchorTime; // periodic
    std::optional<std::uint32_t> dampeningPeriodCentiseconds; // on-change
    std::optional<bool> syncOnStart; // on-change, establish only
    std::vector<std::string> excludedChanges; // on-change, establish only
  };

  /// One node of a subtree filter (RFC 6241 Section 6), structured:
  /// an absolute module-qualified data path (list keys included, e.g.
  /// "/ietf-interfaces:interfaces/interface[name='igb0']/enabled") and,
  /// for a content-match node, the leaf value. No value means a
  /// containment node (a container/list entry: keep its whole subtree)
  /// or a selection node (a leaf: keep that leaf). The nodes are built
  /// into libyang data trees and attached as the anydata
  /// stream-subtree-filter / datastore-subtree-filter; never XML text.
  struct SubtreeFilterNode {
    std::string path;
    std::optional<std::string> value;
  };

  /// One RFC 8639 establish/modify-subscription request, with the RFC 8641
  /// yang-push datastore target. Exactly one of `stream` / `datastore` is
  /// set. At most one filter per target: named, XPath, or subtree
  /// (anydata, built from SubtreeFilterNode trees).
  struct SubscriptionRequest {
    std::optional<std::string> stream; // stream target, e.g. "NETCONF"
    std::optional<std::string>
      replayStartTime; // stream target, establish only
    std::optional<std::string> streamFilterName;
    std::optional<std::string> streamXpathFilter;
    std::vector<SubtreeFilterNode> streamSubtreeFilter; // empty = absent
    std::optional<std::string> datastore; // identity, e.g. "operational"
    std::optional<std::string> selectionFilterRef;
    std::optional<std::string> datastoreXpathFilter;
    std::vector<SubtreeFilterNode> datastoreSubtreeFilter; // empty = absent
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
    // Flattened leaves of the anydata subtree filters, when present.
    std::vector<ConfigEntry> streamSubtreeFilter;
    std::vector<ConfigEntry> datastoreSubtreeFilter;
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
  Result<> validateSubscriptionRequest(
    const SubscriptionRequest& request, bool modify);

  /// Builds the establish/modify/delete-subscription RPC input as libyang
  /// data nodes (never XML text). `id` is set for modify/delete.
  Result<libyang::DataNode> buildSubscriptionRpc(libyang::Context& context,
    const std::string& rpcName,
    std::optional<std::uint32_t> id,
    const SubscriptionRequest& request);

  /// Parses operational ietf-routing RIBs (global and network-instance
  /// mounted) out of a data tree forest.
  std::vector<Route> parseRoutes(const libyang::DataNode& data);
  /// Parses operational network instances out of a data tree forest.
  std::vector<NetworkInstance> parseNetworkInstances(
    const libyang::DataNode& data);
  /// Parses /stelleri-vnet:vnet jail bindings (config + jail-state)
  /// out of a data tree forest.
  std::vector<VnetJail> parseVnetJails(const libyang::DataNode& data);
  /// Parses /stelleri-vnet:vnet epair pairs out of a data tree forest.
  std::vector<EpairPair> parseEpairPairs(const libyang::DataNode& data);
  /// Parses /stelleri-jail:jails (config + supervisor/kernel
  /// state) out of a data tree forest.
  std::vector<Jail> parseJails(const libyang::DataNode& data);
  /// Parses /stelleri-vm:virtual-machines out of a data tree forest.
  std::vector<VirtualMachine> parseVirtualMachines(
    const libyang::DataNode& data);
  /// Parses /stelleri-zfs:zfs out of a data tree forest.
  std::vector<ZfsPool> parseZfsPools(const libyang::DataNode& data);
  /// Parses /ietf-system:system out of a data tree forest.
  SystemConfig parseSystemConfig(const libyang::DataNode& data);
  /// Parses /ietf-system:system-state out of a data tree forest.
  SystemState parseSystemState(const libyang::DataNode& data);
  /// Parses /ietf-keystore:keystore out of a data tree forest.
  /// Secret values are never copied into the result (see SymmetricKey).
  Keystore parseKeystore(const libyang::DataNode& data);
  /// Parses /ietf-truststore:truststore out of a data tree forest.
  Truststore parseTruststore(const libyang::DataNode& data);
  /// Parses /ietf-access-control-list:acls out of a data tree forest.
  std::vector<Acl> parseAcls(const libyang::DataNode& data);
  /// Parses one notification data tree into structured form.
  Notification parseNotification(
    const libyang::DataNode& data, const std::string& eventTime = {});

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
    static Result<NetconfSession> connectUnix(
      const std::string& path, const std::string& yangDir = {});

    /// Connects to a Stelleri instance over DTLS-over-SCTP with mutual
    /// certificates. Plain SCTP is not supported and SSH never exists:
    /// missing certificate material is an error, not a fallback.
    static Result<NetconfSession> connectSctpDtls(
      const DtlsSctpOptions& options);
    static Result<NetconfSession> connectSctpDtls(const std::string& host,
      std::uint16_t port,
      const std::string& certPath,
      const std::string& keyPath,
      const std::string& caPath,
      const std::string& yangDir = {},
      const std::string& username = {},
      const std::string& password = {});

    /// Parse host:port (or [ipv6]:port) target string.
    static Result<std::pair<std::string, std::uint16_t>> parseHostPort(
      const std::string& target);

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
    /// Keystore symmetric+asymmetric keys from the running
    /// configuration, masked (no secret material; see SymmetricKey).
    Result<Keystore> keystore();
    Result<std::vector<SymmetricKey>> symmetricKeys();
    Result<std::vector<AsymmetricKey>> asymmetricKeys();
    /// Truststore certificate/public-key bags, masked likewise.
    Result<Truststore> truststore();
    Result<std::vector<TruststoreCertificate>> truststoreCertificates();
    Result<std::vector<TruststorePublicKey>> truststorePublicKeys();
    /// LLDP operational state from the operational datastore.
    Result<LldpState> lldpState();
    /// LLDP neighbors from the operational datastore.
    Result<std::vector<LldpNeighbor>> lldpNeighbors();
    /// Advertise this instance through LLDP by writing the LLDP
    /// system-name/system-description configuration over NETCONF.
    /// `managementInterface`, when not empty, names the interface
    /// whose addresses are advertised as management addresses.
    Result<> advertiseInstance(const std::string& name,
      const std::string& description,
      const std::string& managementInterface = {});
    /// Wireless association/scan state per interface, operational.
    Result<std::vector<WirelessState>> wirelessStates();
    /// Desired wireless networks from the running configuration
    /// (secrets are never read back into the client structs).
    Result<std::vector<WirelessNetwork>> wirelessNetworks();
    /// Parent wireless radios (configured + operational state).
    Result<std::vector<WirelessRadio>> wirelessRadios();
    /// stelleri-wireless wireless-scan RPC: trigger an on-demand
    /// scan on `interface` and return the scan-cache snapshot from
    /// the RPC output (bssid/ssid/frequency/signal/security only;
    /// channel/AKM detail is operational scan-result state).
    Result<std::vector<WirelessScanResult>> wirelessScan(
      const std::string& interface);
    /// stelleri-wireless wps-push-button RPC (optional pinned bssid).
    Result<> wpsPushButton(const std::string& interface,
      const std::optional<std::string>& bssid = std::nullopt);
    /// stelleri-wireless wps-pin RPC: with no pin the server/
    /// supplicant generates one; returns the PIN in use (empty when
    /// the reply carries none).
    Result<std::string> wpsPin(const std::string& interface,
      const std::optional<std::string>& bssid = std::nullopt,
      const std::optional<std::string>& pin = std::nullopt);
    /// stelleri-wireless dpp-bootstrap-qr-code RPC (DPP: URI).
    Result<> dppBootstrapQrCode(
      const std::string& interface, const std::string& uri);
    /// Netgraph configured nodes/connections plus operational
    /// topology (every kernel node and hook, installed types).
    Result<NetgraphState> netgraphState();
    /// Vnet jail bindings (configured assignment + kernel state
    /// when the jail exists), operational. Jails are bound, never
    /// created, by stelleri.
    Result<std::vector<VnetJail>> vnetJails();
    /// Epair pairs with peer ends and locations, operational.
    Result<std::vector<EpairPair>> epairPairs();
    /// Jails (configured definition + supervisor/kernel state),
    /// operational. Lifecycle is the server's commit through
    /// sparverius; the client only speaks NETCONF.
    Result<std::vector<Jail>> jails();
    /// bhyve guests (definition + supervisor state), operational.
    Result<std::vector<VirtualMachine>> virtualMachines();
    /// ZFS pools/datasets/snapshots (definition + supervisor
    /// state), operational.
    Result<std::vector<ZfsPool>> zfsPools();
    /// The running configuration as flattened leaf entries.
    Result<std::vector<ConfigEntry>> runningConfig();
    /// ietf-system configuration (hostname/timezone/DNS/NTP) from the
    /// running configuration, structured.
    Result<SystemConfig> systemConfig();
    /// ietf-system system-state (platform/clock) from the operational
    /// datastore, structured.
    Result<SystemState> systemState();
    /// Applies interface changes through the candidate datastore.
    /// With `commit` (default) the candidate is committed right away;
    /// without it the edits stay in the candidate for an explicit
    /// commit()/validate()/discard() (confirmed-commit workflow).
    Result<> applyInterfaceEdits(
      const std::vector<InterfaceEdit>& edits, bool commit = true);
    Result<> applyLldpEdits(
      const std::vector<LldpEdit>& edits, bool commit = true);
    Result<> applyWirelessEdits(
      const std::vector<WirelessEdit>& edits, bool commit = true);
    Result<> applyWirelessRadioEdits(
      const std::vector<WirelessRadioEdit>& edits, bool commit = true);
    Result<> applyNetgraphEdits(
      const std::vector<NetgraphEdit>& edits, bool commit = true);
    Result<> applyVnetEdits(const std::vector<VnetJailEdit>& jailEdits,
      const std::vector<EpairPairEdit>& pairEdits,
      bool commit = true);
    Result<> applyJailEdits(
      const std::vector<JailEdit>& edits, bool commit = true);
    Result<> applyVmEdits(
      const std::vector<VmEdit>& edits, bool commit = true);
    Result<> applyZfsEdits(
      const std::vector<ZfsPoolEdit>& edits, bool commit = true);
    Result<> applyNeighborEdits(
      const std::vector<NeighborEdit>& edits, bool commit = true);
    Result<> applyAddressEdits(
      const std::vector<AddressEdit>& edits, bool commit = true);
    Result<> applyStaticRouteEdits(
      const std::vector<StaticRouteEdit>& edits, bool commit = true);
    Result<> applyNetworkInstanceEdits(
      const std::vector<NetworkInstanceEdit>& edits, bool commit = true);
    Result<> applyAclEdits(
      const std::vector<AclEdit>& edits, bool commit = true);
    Result<> applySystemEdits(
      const std::vector<SystemEdit>& edits, bool commit = true);
    Result<> applyNacmEdits(
      const std::vector<NacmEdit>& edits, bool commit = true);
    Result<> applyIpfwEdits(
      const std::vector<IpfwEdit>& edits, bool commit = true);
    Result<> applyAclAttachmentEdits(
      const std::vector<AclAttachmentEdit>& edits, bool commit = true);
    Result<> applySymmetricKeyEdits(
      const std::vector<SymmetricKeyEdit>& edits, bool commit = true);
    Result<> applyAsymmetricKeyEdits(
      const std::vector<AsymmetricKeyEdit>& edits, bool commit = true);
    Result<> applyTruststoreCertificateEdits(
      const std::vector<TruststoreCertificateEdit>& edits, bool commit = true);
    Result<> applyTruststorePublicKeyEdits(
      const std::vector<TruststorePublicKeyEdit>& edits, bool commit = true);
    /// Generic structured edits (edit-config to candidate, merge /
    /// test-then-set / stop-on-error: the only combination the
    /// server implements). Reaches every configurable leaf.
    Result<> applyLeafEdits(
      const std::vector<LeafEdit>& edits, bool commit = true);
    /// Atomic multi-domain commit: the whole batch is built as one
    /// libyang edit forest, sent as ONE edit-config to the candidate,
    /// then committed ONCE. On any edit/commit failure with `commit`
    /// the candidate is discarded, so no domain of the batch is left
    /// half-applied. With `commit` false the batch stays in the
    /// candidate for an explicit commit()/validate()/discard()
    /// (confirmed-commit workflow); the caller then owns discarding
    /// the candidate on failure. An empty batch is a no-op (in
    /// particular it does not commit a candidate it did not touch).
    Result<> applyEditBatch(const EditBatch& batch, bool commit = true);
    /// edit-config without committing (candidate workflow).
    Result<> editConfig(const std::vector<LeafEdit>& edits);
    /// NMDA edit-data to the candidate or operational datastore.
    Result<> editData(
      const std::string& datastore, const std::vector<LeafEdit>& edits);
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
    Result<std::vector<ConfigEntry>> datastoreConfig(
      const std::string& datastore);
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
    Result<> cancelCommit(
      const std::optional<std::string>& persistId = std::nullopt);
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
    /// Enumerate the server's modules from its ietf-yang-library
    /// over NETCONF (operational get-data). NETCONF only: no
    /// local YANG directory is consulted for the enumeration.
    Result<std::vector<SchemaModuleInfo>> schemaModules();
    /// The server's schema tree for completion/typing: modules
    /// enumerated from the server's yang-library, each confirmed
    /// retrievable from the server via get-schema, then walked
    /// in the client schema context (the same modules, loaded
    /// from the client yang directory to parse replies).
    Result<std::vector<SchemaNodeInfo>> schemaTree();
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
    Result<SubscriptionEstablished> establishSubscription(
      const SubscriptionRequest& request);
    /// RFC 8639 modify-subscription.
    Result<> modifySubscription(
      std::uint32_t id, const SubscriptionRequest& request);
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
    explicit NetconfSession(
      std::unique_ptr<libnetconf::client::Session> session,
      std::optional<libyang::Context> context = std::nullopt,
      nc_session* rawSession = nullptr,
      std::optional<libyang::DataNode> mountOperational = std::nullopt);

    /// RAII OperationalScope over the provisioned schema-mount
    /// data, held while building or parsing mounted data. The
    /// client has no operational datastore to persist
    /// auto-provisioned yang-library into (the server provisions
    /// its own), so provisioned-instance records are discarded.
    struct MountScope {
      explicit MountScope(const std::optional<libyang::DataNode>& operational)
        : scope(operational)
      {
      }
      ~MountScope()
      {
        [[maybe_unused]] auto discarded = takeProvisionedMountInstances();
      }
      OperationalScope scope;
    };
    MountScope mountScope() const;

    /// Sends one generic RPC data tree and returns the reply output tree
    /// (empty when the reply carries no output). libnetconf2-cpp binds
    /// only the fixed NETCONF operations, so generic RPCs and
    /// notification reception use the C API in this one wrapper.
    Result<std::optional<libyang::DataNode>> sendRpc(
      const libyang::DataNode& rpc);

    /// Sends one edit forest to the candidate datastore; commits it
    /// unless `commit` is false (candidate workflow).
    Result<> applyEditForest(
      const std::vector<libyang::DataNode>& trees, bool commit = true);
    /// Sends one ietf-netconf RPC built from (path, value) leaves;
    /// a nullopt value creates the node itself (empty leaf/container).
    Result<std::optional<libyang::DataNode>> sendNetconfRpc(
      const std::string& module,
      const std::string& name,
      const std::vector<std::pair<std::string, std::optional<std::string>>>&
        leaves);
    Result<> sendNetconfRpcOk(const std::string& module,
      const std::string& name,
      const std::vector<std::pair<std::string, std::optional<std::string>>>&
        leaves);

    // Declared before the session so it is destroyed after it: the session
    // keeps a raw ly_ctx pointer into this context.
    std::optional<libyang::Context> context_;
    std::optional<libyang::DataNode> mountOperational_;
    std::unique_ptr<libnetconf::client::Session> session_;
    // Non-owning: session_ owns the nc_session. Kept for the generic-RPC
    // and notification C-API wrapper above.
    nc_session* rawSession_{nullptr};
    // Notifications received while waiting for an RPC reply.
    std::vector<Notification> pendingNotifications_;
  };

} // namespace stelleri::client

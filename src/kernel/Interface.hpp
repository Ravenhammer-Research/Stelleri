#pragma once

#include "core/Error.hpp"

#include <array>
#include <cstdint>
#include <optional>
#include <format>
#include <string>
#include <string_view>
#include <tuple>
#include <vector>

namespace stelleri::kernel {

  struct Address {
    int family = 0; // AF_INET or AF_INET6
    std::array<std::uint8_t, 16> bytes{};
    std::uint8_t prefixLength = 0;

    bool operator==(const Address&) const = default;
  };

  /// Counters from struct if_data (net/if.h). There are deliberately no
  /// broadcast fields: FreeBSD has no generic broadcast counter (if_data,
  /// net/if_mib.h ifmibdata, net/if_var.h IFCOUNTER_* and netlink
  /// rtnl_link_stats64 all fold broadcast into inMulticast/outMulticast),
  /// so ietf-interfaces in/out-broadcast-pkts stay absent. ifi_ipackets /
  /// ifi_opackets are totals including multicast and broadcast, so the
  /// unicast fields are derived as total minus multicast (broadcast stays
  /// folded into the multicast fields, exactly as the kernel counts it).
  struct InterfaceCounters {
    std::uint64_t inOctets = 0;
    std::uint64_t outOctets = 0;
    std::uint64_t inUnicast = 0; // ifi_ipackets - ifi_imcasts
    std::uint64_t outUnicast = 0; // ifi_opackets - ifi_omcasts
    std::uint64_t inMulticast = 0;
    std::uint64_t outMulticast = 0;
    std::uint64_t inErrors = 0;
    std::uint64_t outErrors = 0;
    std::uint64_t inDrops = 0;
    std::uint64_t outDrops = 0;
    std::uint64_t unknownProtocols = 0;
    std::uint64_t collisions = 0;
    std::uint64_t discontinuityTime =
      0; // epoch seconds when counters were reset
  };

  /// Media as reported by SIOCGIFMEDIA (words from net/if_media.h).
  struct MediaState {
    std::uint32_t current = 0;
    std::uint32_t active = 0;
    std::uint32_t mask = 0;
    int status = 0; // IFM_AVALID / IFM_ACTIVE
    std::vector<std::uint32_t> supported;

    bool carrier() const;
    bool activeNow() const;
  };

  /// Interface capabilities: low-32 IFCAP bits from SIOCGIFCAP plus
  /// IFCAP2 capabilities (bit >= 32) from the nvlist interface
  /// SIOCGIFCAPNV, by canonical ifconfig name (rxtls4, ipsec_offload,
  /// genevehwcsum, ...). cap2Known is false when the interface has no
  /// IFCAP_NV or the NV ioctl failed; the cap2 lists are then empty and
  /// must not be read as "no IFCAP2 capabilities".
  struct InterfaceCapabilities {
    int enabled = 0;
    int supported = 0;
    std::vector<std::string> cap2Enabled;
    std::vector<std::string> cap2Supported;
    bool cap2Known = false;
  };

  /// One address as reported by the kernel, with provenance for ietf-ip
  /// origin/status. origin is an ietf-ip ip-address-origin identity suffix
  /// (static/dhcp/link-layer/...), status an ietf-ip address status enum.
  struct AddressInfo {
    Address address;
    std::string origin = "static";
    std::string status = "preferred";
    bool tentative = false;
    bool duplicated = false;
  };

  struct InterfaceState {
    std::string name;
    unsigned flags = 0;
    unsigned mtu = 0;
    unsigned ifIndex = 0;
    std::uint64_t speed = 0; // bits per second
    std::uint8_t ifType = 0;
    std::string physAddress;
    std::string description;
    std::vector<Address> addresses;
    std::vector<AddressInfo> addressInfo;
    InterfaceCounters counters;
    std::uint64_t lastChange = 0; // epoch seconds, if_data.ifi_lastchange
    std::uint8_t linkState = 0; // LINK_STATE_* from net/if.h
    std::uint32_t fib = 0;
    bool fibKnown = false;

    bool enabled() const;
  };

  /// Per-address options beyond the address/prefix itself, carried in
  /// ifaliasreq (net/if.h) / in6_aliasreq (netinet6/in6_var.h).
  struct AddressOptions {
    int vhid = 0; // carp(4) virtual host id, 0 = not a carp address
    std::optional<Address> broadcast; // IPv4 broadcast address
    std::optional<Address> destination; // point-to-point peer address
    bool deprecated = false; // IN6_IFF_DEPRECATED
    bool autoconf = false; // IN6_IFF_AUTOCONF
    bool anycast = false; // IN6_IFF_ANYCAST (ifconfig 'anycast')
    bool preferSource = false; // IN6_IFF_PREFER_SOURCE
    std::optional<std::uint32_t> preferredLifetime; // seconds, v6
    std::optional<std::uint32_t> validLifetime; // seconds, v6

    bool operator==(const AddressOptions&) const = default;
  };

  /// Bridge-wide parameters (ifbrparam/ifbropreq, net/if_bridgevar.h).
  struct BridgeParams {
    // Presence marks fields to apply in setBridgeParams(); reads fill
    // every field the kernel reports.
    std::optional<std::uint32_t> timeout; // BRDGSTO, seconds, 0 = never
    std::optional<std::uint16_t> priority; // BRDGSPRI
    std::optional<std::string> protocol; // "stp"/"rstp" (BRDGSPROTO)
    std::optional<std::uint8_t> helloTime; // BRDGSHT
    std::optional<std::uint8_t> forwardDelay; // BRDGSFD
    std::optional<std::uint8_t> maxAge; // BRDGSMA
    std::optional<std::uint8_t> holdCount; // BRDGSTXHC
    std::optional<bool> vlanFilter; // IFBRF_VLANFILTER
    std::optional<bool> defaultQinq; // IFBRF_DEFQINQ
    std::optional<std::uint16_t> defaultPvid; // BRDGSDEFPVID, 0 = none
  };

  /// One bridge member (ifbreq) plus its tagged VLAN set.
  struct BridgeMember {
    std::string name;
    std::uint32_t flags = 0; // IFBIF_* bits (state)
    std::vector<std::string> flagNames; // set flags, ifconfig names
    std::optional<std::uint32_t> pathCost; // 0 = auto
    std::optional<std::uint32_t> addrMax; // 0 = disabled
    std::uint32_t addrCount = 0; // state
    std::optional<std::uint8_t> priority;
    std::optional<std::uint16_t> pvid; // untagged VLAN, 0 = none
    std::optional<std::uint16_t> vlanProto; // ETHERTYPE_VLAN/QINQ
    std::vector<std::uint16_t> taggedVlans;
    bool span = false; // IFBIF_SPAN
  };

  /// One bridge address-cache entry, learned or static (ifbareq via
  /// BRDGRTS; ifconfig bridge 'addr').
  struct BridgeCacheEntry {
    std::string member;
    std::array<std::uint8_t, 6> mac{};
    std::uint16_t vlan = 0;
    bool isStatic = false; // IFBAF_STATIC
    bool sticky = false; // IFBAF_STICKY
    std::uint64_t expire = 0; // ifba_expire, seconds
    bool operator==(const BridgeCacheEntry&) const = default;
  };

  /// A static bridge address-cache entry (ifbareq).
  struct BridgeStaticAddress {
    std::string member;
    std::array<std::uint8_t, 6> mac{};
    std::uint16_t vlan = 0;
    bool operator==(const BridgeStaticAddress&) const = default;
  };

  /// LAGG options (lagg_reqopts/lagg_reqflags, net/if_lagg.h).
  struct LaggOptions {
    std::vector<std::string> hash; // subset of l2/l3/l4
    bool useFlowid = false;
    bool useNuma = false;
    bool lacpStrict = false;
    bool lacpFastTimeout = false;
    bool lacpTxTest = false;
    bool lacpRxTest = false;
    std::uint32_t flowidShift = 0;
    std::uint32_t rrLimit = 0; // roundrobin bucket, 0 = unset/default
    std::uint32_t activePorts = 0; // state only
    std::uint32_t flapping = 0; // state only
  };

  /// VXLAN configuration (ifvxlancfg/ifvxlancmd, net/if_vxlan.h).
  struct VxlanConfig {
    std::uint32_t vni = 0;
    std::optional<Address> local;
    std::optional<Address> remote; // unicast peer or multicast group
    std::uint16_t localPort = 0;
    std::uint16_t remotePort = 0;
    std::uint16_t portRangeLow = 0;
    std::uint16_t portRangeHigh = 0;
    std::uint32_t ftableTimeout = 0;
    std::uint32_t ftableMax = 0;
    std::uint32_t ftableCount = 0; // state only
    std::uint8_t ttl = 0;
    bool learn = true;
    std::string multicastInterface; // vxlandev, empty = none
  };

  /// GENEVE configuration (netlink IFLA_GENEVE_*, net/if_geneve.h).
  /// FreeBSD geneve(4) has no ioctl interface; ifconfig uses netlink
  /// only. mode is create-only in the kernel.
  struct GeneveConfig {
    std::string mode; // "l2"/"l3", empty = unknown/not reported
    std::optional<std::uint32_t> vni; // absent = not configured
    std::optional<Address> local;
    std::optional<Address> remote; // unicast peer or multicast group
    bool remoteIsGroup = false;
    std::uint16_t localPort = 0;
    std::uint16_t remotePort = 0;
    std::uint16_t portRangeLow = 0;
    std::uint16_t portRangeHigh = 0;
    std::uint32_t ftableTimeout = 0;
    std::uint32_t ftableMax = 0;
    std::uint32_t ftableCount = 0; // state only
    std::uint32_t ftableNospace = 0; // state only
    std::uint32_t ftableLockUpgradeFailed = 0; // state only
    std::string multicastInterface; // genevedev, empty = none
    std::string df; // "set"/"unset"/"inherit", empty = not reported
    std::uint8_t ttl = 0;
    bool ttlInherit = true;
    bool dscpInherit = false;
    bool learn = true;
    bool external = false; // IFLA_GENEVE_COLLECT_METADATA
    std::uint64_t txcsumCount = 0; // state only
    std::uint64_t tsoCount = 0; // state only
    std::uint64_t rxcsumCount = 0; // state only
  };

  /// One carp(4) virtual host on an interface, over the generic-netlink
  /// carp family (netinet/ip_carp_nl.h); peer/version/VRRP fields exist
  /// only there. In setCarpVhid(), absent peer/peer6 mean the multicast
  /// groups (224.0.0.18 / ff02::12), absent version means "carp",
  /// absent vrrpPriority/vrrpInterval keep the kernel's current value,
  /// and empty state keeps the current election state. carpVhids()
  /// fills password from the kernel; callers must never report it.
  struct CarpVhid {
    int vhid = 0;
    int advBase = 1;
    int advSkew = 0;
    std::string password; // empty = no authentication key
    std::string state; // init/backup/master; empty = keep current
    std::optional<Address> peer; // IPv4 advertisement destination
    std::optional<Address> peer6; // IPv6 advertisement destination
    std::optional<std::string> version; // "carp" (2) or "vrrpv3" (3)
    std::optional<std::uint8_t> vrrpPriority; // 1..255, vrrpv3 only
    std::optional<std::uint16_t> vrrpInterval; // centiseconds, 0..4095
    bool operator==(const CarpVhid&) const = default;
  };

  /// pfsync(4) configuration over the nvlist interface
  /// (SIOCGETPFSYNCNV/SIOCSETPFSYNCNV, net/if_pfsync.h), which carries
  /// an IPv6 syncpeer and the protocol version. In setPfsyncConfig(),
  /// absent version sends the kernel default
  /// (PFSYNC_MSG_VERSION_DEFAULT).
  struct PfsyncConfig {
    std::string syncDevice; // empty = none
    std::optional<Address> syncPeer; // IPv4 or IPv6; absent = multicast
    std::uint32_t maxUpdates = 0;
    bool defer = false;
    std::optional<std::uint32_t> version; // 1301/1400/1500
    bool syncOk = false; // state only
  };

  /// One wg(4) peer (wg(8) protocol, dev/wg/if_wg.h). In
  /// setWgConfig(), allowedIps replaces the peer's set as a whole,
  /// absent presharedKey sends an all-zero key (clear), absent
  /// persistentKeepalive sends 0 (off), and remove=true deletes the
  /// peer. An endpoint cannot be cleared in the protocol. rxBytes/
  /// txBytes/lastHandshake are state only; presharedKey is never
  /// filled by wgConfig().
  struct WgPeer {
    std::array<std::uint8_t, 32> publicKey{};
    std::optional<std::array<std::uint8_t, 32>> presharedKey;
    std::optional<Address> endpointAddress;
    std::uint16_t endpointPort = 0;
    std::optional<std::uint16_t> persistentKeepalive; // seconds
    std::vector<Address> allowedIps; // address + prefixLength
    bool remove = false;
    std::uint64_t rxBytes = 0; // state only
    std::uint64_t txBytes = 0; // state only
    std::int64_t lastHandshake = 0; // state only, epoch seconds, 0 = never
    bool operator==(const WgPeer&) const = default;
  };

  /// wg(4) device configuration. In setWgConfig(), only present fields
  /// are sent, except privateKey: absent sends an all-zero key (clear),
  /// matching wg(8) with an empty key file. wgConfig() never fills
  /// privateKey (the kernel returns it; the wrapper drops it) and
  /// reports publicKey only when a private key is set.
  struct WgConfig {
    std::optional<std::array<std::uint8_t, 32>> privateKey;
    std::optional<std::array<std::uint8_t, 32>> publicKey; // state only
    std::optional<std::uint16_t> listenPort; // 0 = random on up
    std::optional<std::uint32_t> fwmark; // user-cookie, 0 = off
    bool replacePeers = false;
    std::vector<WgPeer> peers;
  };

  /// if_ovpn global counters (OVPN_GET_STATS): in/out pairs exactly as
  /// the kernel reports them.
  struct OvpnCounters {
    std::uint64_t lostCtrlIn = 0, lostCtrlOut = 0;
    std::uint64_t lostDataIn = 0, lostDataOut = 0;
    std::uint64_t nomemDataIn = 0, nomemDataOut = 0;
    std::uint64_t dataIn = 0, dataOut = 0; // data packets
    std::uint64_t ctrlIn = 0, ctrlOut = 0; // control packets
    std::uint64_t tunnelIn = 0, tunnelOut = 0; // tunnel bytes
    std::uint64_t transportIn = 0, transportOut = 0; // transport bytes
  };

  /// One if_ovpn peer's counters (OVPN_GET_PEER_STATS). Peers and keys
  /// are owned by the OpenVPN daemon; only counters are readable.
  struct OvpnPeerStats {
    std::uint32_t peerId = 0;
    std::uint64_t packetsIn = 0, packetsOut = 0;
    std::uint64_t bytesIn = 0, bytesOut = 0;
  };

  /// Create-time parameters that cannot be set after cloning.
  struct CreateParams {
    std::optional<std::string> laggType; // ethernet/infiniband
    std::optional<std::string> geneveMode; // "l2"/"l3", create-only
  };

  /// ioctl-based configuration of a single network interface.
  class Interface {
  public:
    explicit Interface(std::string name);

    const std::string& name() const { return m_name; }

    Result<> setEnabled(bool enabled);
    Result<> setMtu(std::uint32_t mtu);
    Result<> setDescription(std::string_view description);
    Result<> setFib(std::uint32_t fib);
    Result<std::uint32_t> getFib() const;

    /// Current/active/supported media (SIOCGIFMEDIA).
    Result<MediaState> getMedia() const;
    /// Select media (SIOCSIFMEDIA). The interface must be down.
    Result<> setMedia(std::uint32_t media);

    /// Enabled/supported interface capabilities (SIOCGIFCAP, plus
    /// SIOCGIFCAPNV for IFCAP2 when the interface has IFCAP_NV).
    Result<InterfaceCapabilities> getCapabilities() const;
    /// Request capabilities (SIOCSIFCAP). Bits outside the supported set,
    /// and changes to IFCAP_CANTCHANGE bits, are an error, never masked.
    Result<> setCapabilities(int enabled);
    /// Set/clear IFCAP2 capabilities by canonical name
    /// (SIOCSIFCAPNV). Only the listed capabilities are affected.
    /// Unknown-to-the-table names are passed to the kernel verbatim
    /// (baseline revert of kernel-reported names); kernel rejection
    /// is surfaced.
    Result<> setCap2Capabilities(
      const std::vector<std::pair<std::string, bool>>& changes);

    Result<> addAddress(const Address& address);
    Result<> addAddress(const Address& address, const AddressOptions& options);
    Result<> removeAddress(const Address& address);

    // Generic ifconfig(8) parameters.
    /// Interface flags word (SIOCGIFFLAGS, low+high halves).
    Result<unsigned> flags() const;
    /// Set/clear flag bits by ifconfig name ("arp", "allmulti",
    /// "promisc", "debug", "link0".."link2", "pointopoint", ...).
    /// Unknown names are an error, never ignored.
    Result<> setFlag(const std::string& name, bool on);
    Result<std::int32_t> metric() const; // SIOCGIFMETRIC
    Result<> setMetric(std::int32_t metric); // SIOCSIFMETRIC
    /// Set the link-layer (MAC) address (SIOCSIFLLADDR).
    Result<> setEtherAddress(const std::array<std::uint8_t, 6>& mac);
    /// Assign a random locally-administered unicast MAC
    /// (ifconfig 'ether random', SIOCSIFLLADDR). Returns it.
    Result<std::array<std::uint8_t, 6>> setRandomEtherAddress();
    /// MAC label in mac_text(3) form (SIOCGIFMAC); nullopt when the
    /// interface has no label. Fails when MAC is unavailable.
    Result<std::optional<std::string>> macLabel() const;
    /// Set the MAC label (SIOCSIFMAC, ifconfig 'maclabel'). An empty
    /// string attempts to clear it; kernel/policy refusal is an
    /// error, never hidden.
    Result<> setMacLabel(const std::string& label);
    Result<std::vector<std::string>> groups() const; // SIOCGIFGROUP
    Result<> addGroup(const std::string& group); // SIOCAIFGROUP
    Result<> removeGroup(const std::string& group); // SIOCDIFGROUP
    /// FIB used for encapsulated (outer) tunnel traffic
    /// (SIOC[GS]TUNFIB with ifr_fib, sys/sockio.h): gif/gre/vxlan/wg
    /// only; other drivers reject the ioctl. setTunnelFib rejects a
    /// FIB that does not fit the int ifr_fib.
    Result<std::uint32_t> tunnelFib() const;
    Result<> setTunnelFib(std::uint32_t fib);
    /// 802.1p priority code point (SIOCSLANPCP); nullopt clears it
    /// (IFNET_PCP_NONE). On a vlan interface this is vlanpcp.
    Result<std::optional<std::uint8_t>> pcp() const;
    Result<> setPcp(std::optional<std::uint8_t> pcp);

    /// Create a clone interface (SIOCIFCREATE2). `name` is the name passed to
    /// the clone driver, e.g. "vlan100" or "epair0".
    static Result<> create(const std::string& name);
    static Result<> create(
      const std::string& name, const CreateParams& params);
    /// Destroy this clone interface (SIOCIFDESTROY).
    Result<> destroy() const;
    /// Rename this interface (SIOCSIFNAME, ifconfig 'name'). The new
    /// name must be 1..15 characters and differ from the current one.
    Result<> renameTo(const std::string& newName) const;
    /// Configure this VLAN interface's parent, tag and encapsulation
    /// protocol (SIOCSETVLAN, vlanreq.vlr_proto: ETHERTYPE_VLAN for
    /// 802.1Q, ETHERTYPE_QINQ for 802.1ad; 0 selects 802.1Q).
    Result<> setVlan(
      const std::string& parent, std::uint16_t tag, std::uint16_t proto = 0);
    /// Clear VLAN parent/tag (SIOCSETVLAN with empty parent, tag 0).
    Result<> clearVlan();
    /// Current VLAN parent/tag/proto (SIOCGETVLAN); empty parent when
    /// unconfigured.
    Result<std::tuple<std::string, std::uint16_t, std::uint16_t>> vlan() const;

    // Bridge members (SIOCSDRVSPEC/SIOCGDRVSPEC, BRDGADD/BRDGDEL/BRDGGIFS
    // from net/if_bridgevar.h).
    Result<std::vector<std::string>> bridgeMembers() const;
    Result<std::vector<BridgeMember>> bridgeMemberState() const;
    Result<> addBridgeMember(const std::string& member);
    Result<> removeBridgeMember(const std::string& member);
    /// Apply per-member options (flags, span, STP priority/path cost,
    /// ifmaxaddr, untagged PVID, tagged VLAN set, VLAN protocol). The
    /// member must already be in the bridge. Only fields set in
    /// `member` are applied; flags are set/cleared per `flagChanges`
    /// (name -> on) so untouched flags keep their kernel value.
    Result<> configureBridgeMember(const BridgeMember& member,
      const std::vector<std::pair<std::string, bool>>& flagChanges,
      bool applyTaggedVlans);
    Result<BridgeParams> bridgeParams() const;
    /// Apply the fields present in `params` (presence via the optionals
    /// in the plugin-facing overload below is not needed: every field
    /// is written; callers pass current values for untouched fields).
    Result<> setBridgeParams(const BridgeParams& params);
    Result<> addBridgeStaticAddress(const BridgeStaticAddress& entry);
    Result<> removeBridgeStaticAddress(const BridgeStaticAddress& entry);
    Result<std::vector<BridgeStaticAddress>> bridgeStaticAddresses() const;
    /// Whole bridge address cache, learned and static (BRDGRTS).
    Result<std::vector<BridgeCacheEntry>> bridgeAddressCache() const;

    // LAGG ports/protocol (SIOCGLAGG/SIOCSLAGGPORT/SIOCSLAGGDELPORT/
    // SIOCSLAGG from net/if_lagg.h). Protocol names are the LAGG_PROTOS
    // names: failover, lacp, loadbalance, roundrobin, broadcast, none
    // (fec was removed from FreeBSD; it is not accepted).
    Result<std::vector<std::string>> laggPorts() const;
    Result<std::string> laggProtocol() const;
    Result<> addLaggPort(const std::string& port);
    Result<> removeLaggPort(const std::string& port);
    Result<> setLaggProtocol(const std::string& protocol);
    Result<LaggOptions> laggOptions() const;
    /// Apply hash layers and boolean/numeric options. Boolean options
    /// are applied per `optionChanges` (name -> on).
    Result<> setLaggOptions(const LaggOptions& options,
      const std::vector<std::pair<std::string, bool>>& optionChanges,
      bool applyHash,
      bool applyFlowidShift,
      bool applyRrLimit);

    // Tunnel outer addresses (SIOCSIFPHYADDR/SIOCGIFPHYADDR/SIOCDIFPHYADDR)
    // for gif/gre clones (vxlan has its own commands below, though the
    // kernel also accepts the tunnel ioctls for it). Both addresses
    // must share a family.
    Result<> setTunnel(const Address& source, const Address& destination);
    Result<> clearTunnel();
    Result<std::optional<std::pair<Address, Address>>> tunnel() const;

    // gif(4) options (GIFGOPTS/GIFSOPTS, net/if_gif.h): noclamp and
    // ignore_source. ECN-friendly (IFF_LINK1) and ingress-filter-off
    // (IFF_LINK2) are generic flags, set via setFlag().
    Result<std::vector<std::string>> gifOptions() const;
    Result<> setGifOption(const std::string& name, bool on);

    // gre(4) options (net/if_gre.h): key (GRESKEY, 0 disables),
    // encapsulation protocol (GRESPROTO: IPPROTO_GRE/IPPROTO_MOBILE),
    // checksum/sequence options (GRESOPTS).
    Result<std::uint32_t> greKey() const;
    Result<> setGreKey(std::uint32_t key);
    Result<std::string> greProtocol() const; // "gre" or "mobile"
    Result<> setGreProtocol(const std::string& protocol);
    Result<std::vector<std::string>> greOptions() const;
    Result<> setGreOption(const std::string& name, bool on);

    // vxlan(4) configuration (SIOCSDRVSPEC VXLAN_CMD_*, net/if_vxlan.h).
    Result<VxlanConfig> vxlanConfig() const;
    /// Apply the fields the caller marked present. Address/port/VNI
    /// changes may be rejected by the kernel while the interface is
    /// up/initialised; that error is surfaced, not hidden.
    Result<> setVxlanConfig(
      const VxlanConfig& config, const std::vector<std::string>& fields);
    Result<> addVxlanFtableEntry(
      const std::array<std::uint8_t, 6>& mac, const Address& remote);
    Result<> removeVxlanFtableEntry(
      const std::array<std::uint8_t, 6>& mac, const Address& remote);

    // geneve(4) configuration over netlink (RTM_NEWLINK/RTM_GETLINK,
    // IFLA_LINKINFO kind "geneve", IFLA_GENEVE_* attributes from
    // net/if_geneve.h). There is no ioctl for geneve parameters.
    Result<GeneveConfig> geneveConfig() const;
    /// Apply the fields the caller marked present (same field-name
    /// convention as setVxlanConfig, plus "df", "ttl", "ttl-inherit",
    /// "dscp-inherit", "learn", "external"). All present fields go
    /// in one netlink message, like one ifconfig invocation.
    Result<> setGeneveConfig(
      const GeneveConfig& config, const std::vector<std::string>& fields);

    // carp(4) virtual hosts on this interface, over the
    // generic-netlink carp family (CARP_NL_CMD_GET/SET,
    // netinet/ip_carp_nl.h) because peer/version/VRRP exist only
    // there. When the family is unavailable, reads fall back to
    // SIOCGVH and writes without netlink-only fields to SIOCSVH;
    // writes with peer/version/VRRP fields then fail explicitly.
    // carp is not a clone interface: vhids live on a
    // multicast-capable interface and addresses attach via
    // AddressOptions::vhid. Setting parameters for a vhid with no
    // attached address may fail in the kernel; callers add addresses
    // first.
    Result<std::vector<CarpVhid>> carpVhids() const;
    Result<> setCarpVhid(const CarpVhid& vhid);

    // pfsync(4) over the nvlist interface
    // (SIOCGETPFSYNCNV/SIOCSETPFSYNCNV, net/if_pfsync.h).
    Result<PfsyncConfig> pfsyncConfig() const;
    Result<> setPfsyncConfig(const PfsyncConfig& config);

    // wg(4) WireGuard (SIOCGWG/SIOCSWG, dev/wg/if_wg.h; packed
    // nvlist payload, same protocol wg(8) speaks).
    Result<WgConfig> wgConfig() const;
    Result<> setWgConfig(const WgConfig& config);

    // if_ovpn OpenVPN DCO (SIOCSDRVSPEC/SIOCGDRVSPEC ifdrv commands,
    // net/if_ovpn.h). Peers/keys/socket are daemon-owned and not
    // wrapped; mode and counters are.
    /// Set tun/tap mode (OVPN_SET_IFMODE): "pointopoint" or
    /// "broadcast", always with IFF_MULTICAST, matching OpenVPN.
    /// The kernel refuses (EBUSY) while the interface is up.
    Result<> setOvpnIfmode(const std::string& mode);
    Result<OvpnCounters> ovpnCounters() const; // OVPN_GET_STATS
    Result<std::vector<OvpnPeerStats>> ovpnPeerStats() const;

    // IPv6 ND6 per-interface flags (SIOCGIFINFO_IN6/SIOCSIFINFO_IN6,
    // in6_ndireq from netinet6/nd6.h): accept_rtadv is the autoconf/SLAAC
    // switch, ifdisabled disables IPv6 on the interface, no_dad disables
    // duplicate address detection. There is no per-interface DAD transmit
    // count or temporary-address lifetime in FreeBSD; those YANG leaves
    // are rejected by the plugin, not mapped here.
    struct Nd6Flags {
      bool acceptRtadv = false;
      bool ifDisabled = false;
      bool noDad = false;
      bool autoLinkLocal = false;
      bool noRadr = false; // ND6_IFF_NO_RADR
      bool defaultInterface = false; // ND6_IFF_DEFAULTIF
      bool nud = false; // ND6_IFF_NUD (neighbor unreachability detection)
      bool noPreferIface = false; // ND6_IFF_NO_PREFER_IFACE
      bool stableAddress = false; // ND6_IFF_STABLEADDR
      std::uint32_t raw = 0;
    };
    Result<Nd6Flags> nd6Flags() const;
    Result<> setNd6Flags(const Nd6Flags& flags);

    /// Names of interface cloners available on this system
    /// (SIOCGIFCLONERS), e.g. bridge, epair, gif, lagg, tap, tun, vlan.
    static Result<std::vector<std::string>> cloneTypes();
    static bool isCloneType(const std::string& name);
    /// Load the module providing clone type `name` (kldload) when it
    /// is not already available, then verify the cloner registered.
    static Result<> ensureCloneType(const std::string& name);

    static bool exists(const std::string& name);


    static Result<InterfaceState> get(const std::string& name);
    static Result<std::vector<InterfaceState>> list();

  private:
    std::string m_name;
  };

  std::string formatAddress(const Address& address);

  /// Unicast packets from an if_data total and multicast count
  /// (broadcast is folded into the multicast count by the kernel).
  /// Saturates at 0 if the counters are inconsistent.
  std::uint64_t unicastPackets(std::uint64_t total, std::uint64_t multicast);

  /// ifconfig(8) flag names this wrapper can set/clear, e.g. "arp",
  /// "allmulti", "link1". "arp" is inverted (IFF_NOARP).
  std::vector<std::string> interfaceFlagNames();
  /// Names of the settable flags currently on in `flags`.
  std::vector<std::string> interfaceFlagsOn(unsigned flags);
  /// Bridge member flag names (IFBIF_*): discover, learn, sticky,
  /// private, stp, edge, autoedge, ptp, autoptp, qinq, span.
  std::vector<std::string> bridgeMemberFlagNames();
  /// True when `identity` is a stelleri-if-type identity (a FreeBSD
  /// clone driver with no iana-if-type identity), as opposed to an
  /// iana-if-type identity.
  bool isStelleriIfType(const std::string& identity);
  /// Peer end of an epair interface name ("epair0a" -> "epair0b"), or
  /// nullopt when the name is not an epair end.
  std::optional<std::string> epairPeer(const std::string& name);

  /// Link-local IPv6 addresses of every interface as "fe80::...%ifname",
  /// suitable for getaddrinfo(3) (NETCONF listeners) and LLDP management
  /// addresses.
  Result<std::vector<std::string>> linkLocalAddresses();

  /// ifconfig(8)-style name of a media word, e.g. "1000baseT full-duplex".
  std::string mediaName(std::uint32_t media);
  /// Media subtype named `name` (e.g. "1000baseT"), as the raw if_media.h
  /// word. Case-insensitive.
  std::optional<std::uint32_t> parseMediaSubtype(const std::string& name);
  /// Media option named `name` (e.g. "full-duplex"), as the raw if_media.h
  /// word. Case-insensitive.
  std::optional<std::uint32_t> parseMediaOption(const std::string& name);

  /// Media word for `subtype` (optional) and `options` on top of `current`.
  /// Options named "-x" are cleared instead of set. The media instance
  /// (IFM_IMASK bits, ifconfig 'inst') in `current` is preserved.
  Result<std::uint32_t> composeMedia(std::uint32_t current,
    const std::optional<std::string>& subtype,
    const std::vector<std::string>& options);
  /// As composeMedia, plus set the media instance (0..15, IFM_ISHIFT)
  /// when `instance` is present.
  Result<std::uint32_t> composeMedia(std::uint32_t current,
    const std::optional<std::string>& subtype,
    const std::vector<std::string>& options,
    const std::optional<std::uint8_t>& instance);
  /// Media instance (IFM_IMASK >> IFM_ISHIFT) of a media word.
  std::uint8_t mediaInstance(std::uint32_t media);

  /// IPv6 address with its low 64 bits replaced by the modified
  /// EUI-64 identifier for `mac` (ifconfig 'eui64'): FF:FE inserted in
  /// the middle, universal/local bit inverted. Prefix length and the
  /// high 64 bits come from `prefix`.
  Address eui64Address(
    const Address& prefix, const std::array<std::uint8_t, 6>& mac);
  /// True for a multicast IP address (geneve/vxlan group checks).
  bool isMulticastAddress(const Address& address);

  /// Apply "name"/"-name" low-32 capability changes to `enabled`,
  /// bounded by `supported`. IFCAP2 names are an error here; split them
  /// out with splitCapabilityChanges() first.
  Result<int> applyCapabilityChanges(
    int enabled, int supported, const std::vector<std::string>& changes);

  /// Split "name"/"-name" capability changes into low-32 changes (for
  /// applyCapabilityChanges) and IFCAP2 changes as canonical
  /// name -> on pairs (for setCap2Capabilities). "rxtls" expands to
  /// rxtls4+rxtls6, as in ifconfig(8).
  Result<std::pair<std::vector<std::string>,
    std::vector<std::pair<std::string, bool>>>>
  splitCapabilityChanges(const std::vector<std::string>& changes);

  /// ifconfig(8)-style names of the capability bits in `capabilities`.
  std::vector<std::string> capabilityNames(int capabilities);
  /// Capability bit named `name` (e.g. "rxcsum"), or nullopt when unknown.
  /// Covers every low-32 IFCAP_* bit in net/if.h plus the ifconfig(8)
  /// aliases (tso, wol, toe, hwcsum, ...). IFCAP2 bits (>=32, NV ioctl
  /// only) are deliberately not returned: SIOCGIFCAP cannot report them.
  std::optional<int> parseCapabilityName(const std::string& name);
  /// True for IFCAP2 capability names (rxtls, rxtls4, rxtls6,
  /// ipsec_offload, genevehwcsum, genevehwtso and underscore aliases),
  /// which go through SIOCGIFCAPNV/SIOCSIFCAPNV, not SIOCGIFCAP.
  bool isCap2Name(const std::string& name);
  /// Canonical name for an IFCAP2 name/alias ("IPSEC" -> "ipsec_offload",
  /// "geneve_hwcsum" -> "genevehwcsum"), or nullopt when not IFCAP2.
  /// "rxtls" has no single canonical name and returns nullopt.
  std::optional<std::string> cap2CanonicalName(const std::string& name);
  /// Kernel nvlist name for a canonical IFCAP2 name ("ipsec_offload" ->
  /// "IPSEC", net/if_strings.h), or nullopt when not in the table.
  std::optional<std::string> cap2KernelName(const std::string& canonical);

  /// Effective IP forwarding. FreeBSD has no per-interface forwarding
  /// switch: net.inet.ip.forwarding / net.inet6.ip6.forwarding are
  /// global router-mode sysctls that apply to datagrams received on
  /// every interface. This is the only faithful source for the
  /// ietf-ip forwarding operational leaves; a per-interface config
  /// value that differs from it cannot be satisfied.
  struct GlobalIpForwarding {
    bool ipv4 = false;
    bool ipv6 = false;

    bool operator==(const GlobalIpForwarding&) const = default;
  };
  Result<GlobalIpForwarding> globalIpForwarding();

  /// Base64 for wg(4) keys (YANG binary is base64 on the wire).
  /// Decoding rejects characters outside the alphabet and bad padding.
  std::string base64Encode(const std::uint8_t* data, std::size_t length);
  Result<std::vector<std::uint8_t>> base64Decode(const std::string& text);

  /// IANA ifType identity suffix for a kernel ifi_type (net/if_types.h),
  /// e.g. IFT_L2VLAN -> "l2vlan". Unknown types map to "other", never to a
  /// guessed ethernet/loopback.
  std::string ianaIfType(std::uint8_t ifType);
  /// FreeBSD clone driver for an IANA ifType identity suffix, or nullopt
  /// when the type is physical/ambiguous (ethernetCsmacd, other, ...).
  std::optional<std::string> cloneDriverForIanaType(
    const std::string& identity);
  /// Expected IANA identity suffix for a FreeBSD clone driver, or nullopt.
  std::optional<std::string> ianaTypeForCloneDriver(const std::string& driver);
  /// stelleri-if-type supplement value for a clone driver / interface name:
  /// the driver name itself for FreeBSD-only kinds that iana-if-type cannot
  /// distinguish (epair, tap, tun, disc, carp, enc, pflog, pfsync, stf,
  /// vxlan, wg, ...). This is the value the YANG supplement leaf carries;
  /// ietf-interfaces:type stays primary.
  std::string stelleriIfType(const std::string& cloneDriverOrName);

} // namespace stelleri::kernel

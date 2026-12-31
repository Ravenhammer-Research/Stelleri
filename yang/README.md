# Bundled YANG modules

- `ietf/` - IETF modules copied from the FreeBSD yang package
  (`/usr/local/share/yang/modules/yang/standard/ietf/RFC`), latest revisions
  relevant to interfaces, routing, network instances, ACLs and NETCONF.
  Exception: `ietf-inet-types@2025-12-22` and `ietf-yang-types@2025-12-22`
  are the exact RFC 9911 texts (RFC 9911 obsoletes RFC 6991); the same
  revisions also ship in `libyang/`. `ietf-ethertypes@2019-03-04`
  (RFC 8519) is bundled because `ietf-packet-fields` imports it for the
  ACL `ethertype` leaf. Ethernet-header ACL matching is implemented
  by the firewall plugin (`eth`/`mixed-eth-ipv4`/`mixed-eth-ipv6`/
  `mixed-eth-ipv4-ipv6` ACL types compile to ipfw `O_LAYER2` +
  `O_MACADDR2`/`O_MAC_TYPE`); the `match-on-eth`/`eth`/`mixed-eth-*`
  features are advertised alongside `match-on-ipv4`/`match-on-ipv6`.
  Layer-2 rules only evaluate on the Ethernet ipfw invocation, so
  they need `net.link.ether.ipfw=1` (or a bridge) on the host to see
  frames; stellerid does not set that sysctl.
  `ietf-hardware@2018-03-13` (RFC 8348) is the exact RFC text,
  bundled because `HardwarePlugin` populates the component list
  (chassis, cpu, memory and network-port components from libdevinfo
  plus the hw.* sysctls); `iana-hardware@2018-03-13` is the exact
  RFC 8348 text of its identity module, bundled under `iana/`. The
  deprecated `ietf-hardware-state` appendix module is not bundled.
  No `ietf-hardware` features are advertised: `entity-mib` (no
  ENTITY-MIB), `hardware-state` (no derivable admin/oper state) and
  `hardware-sensor` (no sensor readings) stay out of the schema.
  iana-hardware has no memory or NIC identity, so memory is class
  `module` and a network interface device is class `port`.
  Manufacturer/model/serial/revision leaves are not populated:
  devinfo and hw.* do not report them. The config-true leaves
  (alias/asset-id/uri) are stored configuration only.
  Network topology (`ietf-network`/`ietf-network-topology`, RFC 8345;
  `ietf-l3-unicast-topology`, RFC 8346) is deliberately not bundled:
  nothing populates it. Kernel routes are operational data under
  `ietf-routing` RIBs and link adjacency is `openconfig-lldp` neighbor
  state, so a topology tree would only duplicate those under invented
  node/link identities.
  `ietf-system@2014-08-06` (RFC 7317) is the exact RFC text, bundled
  because `SystemPlugin` implements hostname, timezone-name, the DNS
  resolver and NTP server configuration plus `system-state` platform/
  clock state from it; the `timezone-name` and `ntp` features are
  advertised, `authentication`/`local-users`/`radius`/
  `radius-authentication` are not (no password-database management from
  stellerid) and neither are `ntp-udp-port`/`dns-udp-tcp-port`
  (ntp.conf/resolv.conf have no per-server port). Checked against the
  YangModels/yang `standard/ietf` and `standard/iana` listings
  2026-12-27: `ietf-ntp` is the fuller NTP model and stays unbundled
  until NTP management grows past the ietf-system client list;
  `ietf-system-tacacs-plus` augments ietf-system for TACACS+ clients
  stelleri does not have.
- `iana/` - IANA modules (`iana-if-type`, `iana-routing-types`, and
  `iana-crypt-hash@2014-08-06`, the exact RFC 7317 text imported by
  `ietf-system`; the copy under `libnetconf2/` is the older
  2014-04-04 draft revision).
- `openconfig/` - OpenConfig modules from `openconfig/public` (LLDP and its
  imports: interfaces, types, VLAN, platform/transport types). The `ietf-*`
  imports are resolved from `ietf/` instead of being duplicated here.
- `libnetconf2/` - modules shipped with libnetconf2, used by the NETCONF
  server configuration (`ietf-netconf-server`, `ietf-ssh-server`, keystore and
  truststore models).

  Keystore/truststore (registered and implemented in `SchemaContext`,
  before `stelleri-wireless` and `stelleri-sctp-server`, so their
  leafrefs/augments resolve): `ietf-crypto-types@2024-10-10`
  (RFC 9640), `ietf-keystore@2024-10-10` (RFC 9642),
  `ietf-truststore@2024-10-10` (RFC 9641), `ietf-tls-common` /
  `ietf-tls-server@2024-10-10` (RFC 9645) and
  `ietf-netconf-server@2025-04-24`. Advertised features are exactly
  what is resolved: crypto-types `cleartext-symmetric-keys`,
  `cleartext-private-keys`, `one-asymmetric-key-format`; keystore
  `central-keystore-supported`, `inline-definitions-supported`,
  `asymmetric-keys`, `symmetric-keys`; truststore
  `central-truststore-supported`, `inline-definitions-supported`,
  `certificates` (not `public-keys`); tls-common `tls12` (not
  `hello-params`); tls-server `server-ident-x509-cert`,
  `client-auth-supported`, `client-auth-x509-cert` (no raw public
  keys, PSK identities or keepalives); netconf-server
  `central-netconf-server-supported` only (no ssh/tls listen or
  call-home -- those transports are never served; the tcp/ssh
  modules arrive as import-only dependencies). Hidden/encrypted
  keys and passwords, CSR generation and certificate-expiration
  notifications are not implemented and their features stay off, so
  configuring them fails validation instead of being stored
  unresolved. The keystore/truststore containers and secret leaves
  carry the RFCs' `nacm:default-deny-write`/`default-deny-all`
  annotations; there are no ad-hoc NACM or system key leaves
  (`ietf-system` authentication features are not advertised).

  Consumers: `stelleri-wireless` `passphrase-keystore-ref` /
  `password-keystore-ref` resolve central symmetric keys
  (`octet-string-key-format` cleartext bytes) at apply time, and a
  keystore-only commit re-applies wireless so rotation takes
  effect. DTLS-over-SCTP endpoints take their server identity and
  client-authentication from the endpoint's
  `tls-server-parameters` (ietf-tls-server groupings): certificate
  case, inline or `central-keystore-reference` to an asymmetric
  key + named certificate; `ca-certs`/`ee-certs` inline or
  `central-truststore-reference` to a certificate bag. `cert-data`
  is the RFC 9640 CMS degenerate SignedData form (a bare DER
  certificate is also accepted); certificates are extracted and
  the chain/key/CA are materialized as PEM files under
  `--dtls-material-dir` (default `<data-dir>/dtls`, 0700, key
  0600) for libnetconf2's path-based listener API, and re-resolved
  on every commit so rotation swaps the live DTLS parameters.
  Configured material that does not resolve fails the endpoint
  closed; the bootstrap `--sctp`/`--dtls-cert`/`--dtls-key`/
  `--dtls-ca` flags serve only until a `netconf-server` tree is
  configured. Note the mandatory server-identity choice in the
  tls-server grouping: a configured sctp-dtls endpoint must now
  carry `tls-server-parameters` to validate.
- `libyang/` - libyang's internal modules (same revision as the vendored
  libyang in `3rdparty/libyang/modules`). They are required by the libyang
  context itself (for example `ietf-yang-semver`).
Local modules (namespace `urn:stelleri:params:xml:ns:yang:<module>`),
each holding only the FreeBSD mechanism no standard module models:

- `stelleri-if-type@2026-12-27.yang` - interface type identities for the
  FreeBSD clone drivers with no `iana-if-type` identity (`epair`, `tap`,
  `tun`, `gif`, `gre`, `vxlan`, `geneve`, `wg`, `ovpn`, `me`, `disc`,
  `enc`, `faith`, `pflog`, `pfsync`); values of the standard
  `ietf-interfaces:type` leaf. Reason: checked `iana-if-type`
  (2026-10-23) - it has `bridge`, `l2vlan`, `ieee8023adLag`,
  `softwareLoopback`, `sixToFour` (stf) and `ieee80211` (wlan), but for
  the tunnel clones only the generic `tunnel`, which does not say which
  driver or which parameters apply, and nothing at all for
  epair/tap/tun/disc/enc/faith/pflog/pfsync. There is no
  `ieee8021dBridge` identity in iana-if-type; bridges are `bridge`.
  carp gets no identity: since FreeBSD 10 carp(4) is not a
  pseudo-interface and has no cloner. pppoe gets none: FreeBSD has no
  such cloner.
- `stelleri-interfaces@2026-12-27.yang` - augments `ietf-interfaces`
  (RFC 8343) and the `ietf-ip` (RFC 8344) address lists with the
  FreeBSD parameters no standard module models: `managed`,
  `clone-type`, generic ifconfig flags (`arp`, `allmulti`, `promisc`,
  `link0`..`link2`, ...), `metric`, `ether-address`, `groups`,
  `bind-tunnel-ni-name`, `pcp`, ND6 flags beyond ietf-ip, VLAN
  `parent-interface`/`vlan-id`/`vlan-protocol`/`vlan-pcp`,
  `member-interfaces`, the `bridge` container (STP, vlanfilter,
  per-member flags/PVID/tagged sets, static entries), `lagg-protocol`
  plus the `lagg` container (type/hash/options; `fec` removed, FreeBSD
  removed that protocol), gif/gre `tunnel-source`/`tunnel-destination`
  plus `gif`/`gre` option containers, the `vxlan` container (VNI,
  endpoints, ports, ftable), the `geneve` container (mode/VNI/
  endpoints/ports/port-range/ftable timeout+maxaddr/dev/df/ttl+
  ttl-inherit/dscp-inherit/learn/external, over netlink
  `IFLA_GENEVE_*` -- geneve(4) has no ioctl; mode is create-only),
  the `carp` vhid list, the `pfsync` container, `media`,
  `media-instance` (ifconfig `inst`), `media-options`,
  `capabilities`, `ether-address-random` (ifconfig `ether random`),
  per-address `vhid`/`broadcast-address`/`destination-address`/
  deprecated/autoconf/`anycast`/`prefer-source`/`eui64`/lifetimes,
  and the `kernel-state`/`vlan-state`/`bridge-state` (including the
  learned `address-cache`)/`lagg-state`/`tunnel-state`/`vxlan-state`/
  `geneve-state`/`carp-state`/`pfsync-state`/`media-state` (including
  `instance`)/`capability-state` operational containers. Geneve
  reason: checked 2026-12-27 -- no IETF/IANA/OpenConfig/IEEE module
  models GENEVE interface configuration; openconfig-if-tunnel covers
  generic tunnel endpoints only, not VNI/mode/ftable/DF/TTL/DSCP
  inheritance, so the container mirrors the local `vxlan` container
  and the FreeBSD netlink attributes. Reason: standard-first check 2026-12-27 -
  ietf-interfaces/ietf-ip cover name/description/type/enabled,
  addresses, neighbors, MTU and autoconf and are used for those;
  ieee802-dot1q-bridge models an 802.1Q bridge component and VLAN
  registration, not bridge(4) members/STP/vlanfilter, and bundling it
  would leave most of it unpopulated; openconfig-interfaces has no
  aggregation (lagg) configuration and otherwise duplicates
  ietf-interfaces; openconfig-vlan-types is typedefs and TPID
  identities only, with no interface VLAN configuration and no PCP
  anywhere; ietf-vrrp models VRRP, not carp(4) vhids. wlan VAPs are
  cloned from a parent radio and configured by `stelleri-wireless`,
  not here. Known unmodeled ifconfig(8) parameters (audited against
  the FreeBSD 16.0-CURRENT ifconfig(8) man page, 2026-12-27): wg
  keys/peers and ovpn daemon-owned parameters (daemon protocols, not
  ioctls); carp `peer`/`mcast`/`peer6`/`mcast6`/`carpver`/
  `vrrpprio`/`vrrpinterval` (generic-netlink only, `ip_carp_nl.h`);
  pfsync IPv6 `syncpeer` and `version` (`SIOCSETPFSYNCNV` nvlist,
  needs libnv linkage); IFCAP2 capabilities `rxtls4`/`rxtls6`/
  `ipsec_offload`/`genevehwcsum`/`genevehwtso`
  (`SIOCGIFCAPNV`/`SIOCSIFCAPNV` nvlist, needs libnv; recognized and
  rejected explicitly, never silently dropped); the one-shot flush
  actions (bridge `flush`/`flushall`, `vxlanflush`/`vxlanflushall`,
  `geneveflush`/`geneveflushall`) and wlan `scan` -- the plugin
  interface has apply/operational only, no RPC dispatch; `maclabel`
  (MAC framework, optional kernel support); interface rename
  (`name`, `SIOCSIFNAME`) -- the YANG list key is the interface name,
  so a rename leaf would desynchronize config and kernel identity;
  the wlan cloned-interface long tail beyond `stelleri-wireless`
  (ampdu/amsdu/ht/wme/mesh/tdma/wep/mac-ACL/... -- see the wireless
  module); and `spanpri`, which does not exist in FreeBSD ifconfig
  (it is OpenBSD `spanpriority`; FreeBSD bridge `priority` is
  modeled).
  Tunnel-FIB binding, checked 2026-12-27: no standard module models
  selecting the forwarding instance for a tunnel's outer
  (encapsulated) traffic. ietf-network-instance (RFC 8529)
  `bind-ni-name` binds the interface itself (and its ipv4/ipv6
  containers) to an instance -- the inner side -- and has no
  tunnel/outer variant; iana-if-type has only the generic `tunnel`
  identity and iana-tunnel-type (RFC 8675) is identity-only;
  openconfig-interfaces (bundled) and openconfig-if-tunnel model
  tunnel endpoints/encapsulation, not an outer FIB or network
  instance; no IETF/IANA/IEEE 802 module covers it. FreeBSD's
  mechanism is SIOCSTUNFIB/SIOCGTUNFIB (`ifr_fib`, sys/sockio.h;
  gif/gre/vxlan/wg drivers, ifconfig 'tunnelfib'), so
  `stelleri-interfaces:bind-tunnel-ni-name` is a local leafref to
  the ietf-network-instance name, resolved through that instance's
  `stelleri-fib:fib`; the numeric kernel value stays
  operational as `kernel-state/tunnel-fib`. There is no numeric
  configuration leaf: the instance name is the single source.
- `stelleri-routing@2026-12-27.yang` - augments `ietf-routing`: the
  control-plane-protocol `network-instance` leaf, the RIB `fib` leaf, and
  the route `flags` leaf. Kernel routes themselves are operational data
  under `/ietf-routing:routing/ribs/rib/routes` (RFC 8349), observed via
  yang-push (RFC 8641); there is no local route container or
  route-change notification.
- `stelleri-fib@2026-12-27.yang` - the only local addition to
  `ietf-network-instance`: the `fib` leaf (FreeBSD FIB number).
  There is no stelleri network-instance module and no local
  root-type case; instances use the RFC 8529 mandatory root-type
  choice (`vrf-root`/`vsi-root`/`vv-root` schema-mount points).
  Checked 2026-12-31: `ietf-network-instance` has no FIB-number
  leaf, `ietf-routing` (RFC 8349) models RIBs/control-plane
  protocols without a kernel routing-table id, and the OpenConfig
  network-instance models name forwarding instances without a
  FreeBSD FIB id, so the leaf stays local.
- `stelleri-ipfw@2026-12-27.yang` - augments `ietf-access-control-list`
  and `ietf-network-instance`: `ipfw-set` per ACL, `firewall-set` per
  network instance, and the feature-gated (`ipfw-nat`, `ipfw-dummynet`,
  neither advertised until implemented) NAT/dummynet ACE actions.

LLDP has no IETF YANG module; `openconfig-lldp` is the model used, with
no local LLDP module.

Wireless station (client) mode, checked 2026-12-27 against the
YangModels/yang catalog: `standard/ietf` (RFC) has no wireless LAN
module (`ietf-microwave-radio-link` is point-to-point microwave
topology; no RFC module mentions an SSID outside IPFIX) and
`standard/iana` contributes only the `iana-if-type:ieee80211` identity,
which is the type of the `ietf-interfaces` entry the wireless augment
hangs off. `standard/ieee/published/802.11` and
`standard/ieee/draft/802.11` contain no module at all (README only), so
there is no published IEEE 802.11 YANG; the nearest IEEE module,
`ieee802-dot1x`, models the 802.1X PAE state machines/timers but no
SSID, scan results, or EAP method/identity/credential leaves, and most
of its tree would be unpopulated here, so it is not bundled. The
OpenConfig WiFi models (`openconfig-access-points`,
`openconfig-ap-manager`, `openconfig-wifi-mac`, `openconfig-wifi-phy`)
model the access-point/controller side -- radios broadcasting SSIDs,
clients associated to the AP, RADIUS server-groups -- with no station
desired-network list, scan-result list, supplicant EAP credentials, or
this-host-as-client association state; populating them would assert
this host is an AP, so they are not bundled either. What is bundled
exact from openconfig/public is `openconfig/openconfig-wifi-types.yang`
(revision 2025-11-03, imports only the already-bundled
`openconfig-extensions`): its `OPERATING_FREQUENCY` and `CLIENT_STATE`
identities are the values of the band/client-state leaves below.

- `stelleri-wireless@2026-12-27.yang` - augments `ietf-interfaces`
  entries of type `iana-if-type:ieee80211`: desired networks
  (SSID, security mode reusing the `openconfig-wifi-mac` opmode names
  OPEN/WPA2_PERSONAL/WPA3_SAE/WPA3_2_SAE_TRANSITION/WPA2_ENTERPRISE/
  WPA3_ENTERPRISE/ENHANCED_OPEN, passphrase, EAP supplicant fields
  incl. FAST/SIM/AKA, 802.11r FT/FILS AKMs, WPS/DPP network fields,
  priority/hidden/BSSID pin/frequency list/PMF), wlan VAP cloning
  (mode station/IBSS/mesh/monitor/hostap + parent-device), the
  net80211 roaming/power-save/background-scan knobs, bgscan
  roam thresholds, and operational association state (incl. kernel
  regdomain country/SKU) + scan results. This is exactly the
  FreeBSD net80211 ioctl + wpa_supplicant control-socket surface;
  no standard module above models it. The `wireless-scan`,
  `wps-push-button`, `wps-pin` and `dpp-bootstrap-qr-code` RPCs
  exist for the same reason: checked 2026-12-27, no IETF/IANA/
  IEEE/OpenConfig module defines a station scan trigger or
  WPS/DPP enrolment action (OpenConfig's are AP-side). Secret
  references (`passphrase-keystore-ref`, `password-keystore-ref`)
  use the standard `ietf-keystore` central-symmetric-key-ref
  (RFC 9640, already bundled under `libnetconf2/`) rather than a
  local secret-reference type; only cleartext symmetric keys are
  resolved. Kernel country/regdomain setting is deliberately not
  a leaf: `IEEE80211_IOC_REGDOMAIN` needs a channel list built
  from the lib80211 regdata database, which is not linked yet, so
  `country` goes to wpa_supplicant and the kernel value is
  reported in state.

- `stelleri-netgraph@2026-12-27.yang` - the FreeBSD netgraph(4)
  graph: nodes (name/type/managed), connections (hook-to-hook
  edges), typed parameters for ether/iface/eiface/bridge/vlan/
  pppoe/ppp/pptpgre/l2tp/cisco/etf/hub/socket/ksocket/bpf/
  one2many/tee/echo/frame_relay/hole and atm state, and
  operational topology
  (every kernel node incl. unnamed, its hooks and far ends, and
  installed types). Reason: checked 2026-12-27 against the
  YangModels/yang catalog (`standard/ietf/RFC`,
  `standard/ietf/DRAFT`, `standard/iana`) and the RFC index --
  there is no IETF or IANA netgraph model, and no standard module
  models a graph of kernel packet-processing nodes joined by
  named hooks that can be created, connected and shut down.
  Nearest modules, and why they do not cover it:
  `ietf-interfaces` (RFC 8343) models interfaces only (no nodes,
  hooks or edges); `ietf-network`/`ietf-network-topology`
  (RFC 8345) is abstract topology with no creation, hook
  connection or per-type control and nothing populates it (see
  above); `iana-if-type` is identities only. Per node type,
  where a standard model covers the function it is referenced
  rather than reinvented (the node's `interface` leafref joins
  the two views), and the local leaves are only the
  netgraph-specific remainder: ether/eiface -> `ietf-interfaces`
  ethernetCsmacd + `ietf-ip` for the interface, local hooks and
  ng_ether promisc/auto-source/enaddr/multicast; iface -> the ngN
  `ietf-interfaces` entry + `ietf-ip`, local hooks and
  point-to-point/broadcast; bridge -> a bridge(4) interface is
  `ietf-interfaces` type `bridge` with `stelleri-interfaces`
  members, and `ieee802-dot1q-bridge` (IEEE 802.1Q-2022) is
  deliberately not bundled: it models a VLAN-aware bridge
  component (filtering database keyed by address/VIDs/database,
  VLAN registration, MST, PVID) which ng_bridge is not (no VLAN
  awareness, no spanning tree, no static FDB config; its learned
  host table is state), so bundling it would assert semantics
  the node does not have -- the same call `stelleri-interfaces`
  makes for bridge(4); local leaves are the exact
  `ng_bridge_config`, persistent mode, learned hosts and
  per-link statistics. vlan -> interface tagging is
  `iana-if-type:l2vlan` + `stelleri-interfaces`
  parent/vlan-id; local is ng_vlan hook multiplexing.
  pppoe/ppp/pptpgre/l2tp -> checked: no `ietf-ppp`, no
  OpenConfig PPP/PPPoE model, the only IETF PPPoE model
  (draft-han-netmod-intf-ext-pppoe-yang) expired 2018 unadopted;
  `iana-if-type` gives the `ppp`/`pppMultilinkBundle` identities
  for the resulting interface and `ietf-ip` its addresses;
  local is ng_pppoe session hooks/roles/service names, mode and
  enaddr, ng_ppp bundle/link data-plane config (multilink
  mrru/short-seq/round-robin included), ng_pptpgre session and
  ng_l2tp tunnel/session config. LCP/IPCP/IPV6CP/CCP/auth are
  not ng_ppp parameters -- ng_ppp forwards control protocols to
  a daemon over bypass -- so no leaf negotiates them or holds
  credentials; that daemon integration is a stated gap. Ether
  multicast membership is write-only: ng_ether has add/delete
  only and no ioctl/PF_ROUTE report attributes refcounted
  memberships to ng_ether, so no state is invented. Mounted
  netgraph containers under network instances merge into the
  one global kernel graph; duplicate node names/hook endpoints
  across mounts are commit errors.
  ksocket as a UDP tunnel endpoint -> the tunnel interface is
  `ietf-interfaces` type `tunnel` (UDP sub-identity
  `iana-tunnel-type:udp`, RFC 8675, identity-only and not
  bundled because nothing populates it) + `ietf-ip`; local is
  the socket(2) parameters. one2many is NOT a link aggregation:
  it is fan-out/multiplexing (one hook to many, round-robin/all/
  failover), with no LACP or aggregation identity, so
  `ieee802-dot3ad-lag` does not apply and is not used; LAG
  coverage in stelleri is lagg interfaces only. socket/bpf/tee/
  echo and every other type have no standard counterpart; the
  generic graph plus typed parameters are the whole model. The
  graph lives in the datastore like everything else
  (candidate/commit/rollback/NACM/subscriptions), reconciled by
  NetgraphPlugin over a PF_NETGRAPH control socket; shrike
  reaches it only through NETCONF to stellerid -- there is no
  netgraph client in the client library and no ngctl anywhere.

Parent radios, checked 2026-12-27: a FreeBSD parent device
(`ath0`, `iwlwifi0`, `iwn0`, ...) is not a usable interface -- no
ifnet/ifIndex/addresses/oper-status; it is named by the
`net.wlan.devices` sysctl and only becomes usable when a `wlanN`
VAP is cloned from it (`SIOCIFCREATE2` + `ieee80211_clone_params`
`icp_parent`/`icp_opmode`, ifconfig `wlandev`/`wlanmode`). No
standard module models that parent/VAP split: `ietf-interfaces`
(RFC 8343) models only interfaces and its
`lower-layer-if`/`higher-layer-if` leafrefs point at other
interface entries, so a parent entry there would be a fabricated
interface; `iana-if-type` contributes only the `ieee80211`
identity for the VAP; `openconfig-wifi-types` is identities only
(its `OPERATING_FREQUENCY` values are reused for radio bands);
there is no `ieee802-dot11` module (above); the OpenConfig AP
models (`openconfig-wifi-phy`/`-mac`, `openconfig-access-points`)
key radios by AP slot under an access point broadcasting SSIDs,
not a host parent device VAPs clone from; `ietf-hardware`
(RFC 8348) can name a component but has no bands/channels/
capabilities or regulatory/tx-power config. So the parent radio
is its own list, `/stelleri-wireless:wireless/radio` (config
`country`/`regdomain`/`tx-power-max`; state driver, VAPs,
supported modes, bands, named + raw capabilities, usable channel
list, kernel country/SKU, tx-power), populated from
`net.wlan.devices` plus `SIOCG80211` ioctls
(`IEEE80211_IOC_DEVCAPS`/`CHANINFO`/`REGDOMAIN`/`TXPOWER`/
`TXPOWMAX`) issued through a VAP of the radio -- the ioctls are
ic-level but dispatched by VAP name, so a radio with no VAP
reports name/driver/present only. `tx-power-max` is applied via
`SIOCS80211 IEEE80211_IOC_TXPOWMAX` to the radio's VAPs (the
kernel cap is per-VAP); `country`/`regdomain` are checked
against kernel state and a mismatch fails the commit naming the
lib80211 regdata gap, never stored as if applied. The VAP
`parent-device` leaf is a leafref to the radio list with
`require-instance false` (radios are discovered hardware; a
config entry is only needed for radio config leaves).

- `stelleri-vnet@2026-12-27.yang` - FreeBSD VNET (VIMAGE) jails:
  a binding list naming an existing jail by name, the interfaces
  loaned into its virtual network stack, epair pairs with
  per-end jail assignment, a `peer-interface` augment on
  `ietf-interfaces`, and per-jail operational state (jid, vnet,
  persist, path, hostname, interfaces present inside the jail
  incl. its own lo0, assigned-interface locations). Reason:
  checked 2026-12-27 against the YangModels/yang catalog
  (`standard/ietf/RFC`, `standard/ietf/DRAFT`, `standard/iana`),
  the RFC index, and the bundled IETF/IANA/OpenConfig modules --
  there is no IETF or IANA jail, container, network-namespace or
  virtual-network-stack module. Nearest modules, and why they do
  not cover it: `ietf-network-instance` (RFC 8529) models
  VRF/VSI forwarding instances inside one stack (mandatory
  `root-type` choice: `vrf-root`/`vsi-root`/`vv-root` schema-mount
  points, `bind-ni-name` interface binding; the local
  `stelleri-fib` adds only the `fib` leaf) -- a
  FIB/VRF selection is not a jail, and binding an interface there
  does not make it leave the host stack, disappear from the host,
  or lose its host configuration the way `SIOCSIFVNET` does;
  `ietf-logical-network-element` (RFC 8530) models logical
  devices behind a schema-mount root, with no jail identity,
  prison parameters, or interface loan/reclaim lifecycle;
  OpenConfig network-instance types (`DEFAULT_INSTANCE`,
  `L3VRF`, `L2VSI`, `L2P2P`, `L2L3`) are the same
  forwarding-instance concept. `iana-if-type` (2026-10-23) has
  no epair/veth identity (`stelleri-if-type:epair` already
  covers the type), and `openconfig-interfaces` has no
  paired-interface/peer leaf and otherwise duplicates
  `ietf-interfaces` here. `draft-ietf-netmod-intf-ext-yang`
  defines exactly a `peer-interface` leaf for virtual interface
  pairs interconnecting network namespaces, but as of the
  2026-12-27 check it is still an Internet-Draft, not an RFC,
  and the rest of that module would be mostly unpopulated here,
  so the leaf is defined locally with the draft's name and
  semantics and can migrate if the draft is published; the
  draft module is not bundled. The per-jail mounted tree is
  the `vnet-root` schema-mount point this module augments onto
  the `stelleri-jail` jail list: shared schema (the same
  ietf-interfaces/ietf-ip/ietf-routing/ietf-access-control-list
  modules as the host tree), applied inside the prison by a
  forked `jail_attach` worker after interfaces are loaned in
  (interface enabled/MTU, IPv4/IPv6 addresses, static routes;
  mounted ACLs and anything else beyond that are rejected at
  commit naming the node, never dropped or applied host-side).
  Boundary (split decided 2026-12-27): sparverius supervises
  jails (prison lifecycle over the IPC in
  `docs/sparverius-ipc.md`, configured through `stelleri-jail`);
  stelleri owns configuration and networking, so this plugin
  loans/reclaims interfaces, owns epair pairs and applies the
  mounted tree, and never creates a prison itself. A binding
  with assigned interfaces fails the commit plainly if the jail
  is absent or has no vnet; a binding without assignments may
  name a not-yet-created jail (pre-provisioning, state reports
  it absent). Gaps, stated plainly: mounted ACLs, non-static
  routing, bridge/lagg/vlan/wireless and neighbor configuration
  inside a jail are rejected, not applied; an assigned
  interface must have no managed `ietf-interfaces` entry and no
  host addresses, `bind-ni-name` or wireless config (the move
  strips host config, and the interfaces plugin would try to
  configure an absent interface); a reclaimed interface returns
  unconfigured and host-side configuration for it applies from
  the next commit, because the vnet plugin reconciles after
  the host plugins; an epair pair already in the previous
  config with neither end host-visible is not recreated
  automatically (both ends loaned, or destroyed externally --
  pair-state reports absent rather than recreating under a
  running jail); foreign (unconfigured) jails are not listed,
  only configured bindings are reported. Interface
  loan/reclaim is `SIOCSIFVNET`/`SIOCSIFRVNET` with the jail
  resolved name-to-jid via `jail_get`; listing interfaces
  inside a jail and applying the mounted tree fork a child
  that `jail_attach`es there -- the daemon itself never
  attaches.

- `stelleri-jail@2026-12-27.yang` - jail definitions and
  desired running state: path/dataset root, hostname, persist,
  vnet, ip4/ip6 prison addresses, allow-* flags, children-max,
  enforce-statfs, devfs-ruleset, exec-start/exec-stop argv
  (never a shell string), restart policy, depends, mounts,
  rctl limits, supervisor/kernel state. Reason: checked
  2026-12-27 against the YangModels/yang catalog
  (`standard/ietf/RFC`, `standard/ietf/DRAFT`, `standard/iana`),
  the RFC index, openconfig/public and the IEEE 802 models --
  no jail/container/prison module exists.
  `ietf-network-instance` (RFC 8529) is a forwarding instance
  with no prison identity or lifecycle;
  `ietf-logical-network-element` (RFC 8530) is a schema-mount
  point with no jail parameters; `ietf-system` (RFC 7317,
  implemented) models the host; `ietf-hardware` (RFC 8348,
  implemented) and openconfig-platform are component
  inventory. Boundary: sparverius owns supervision (prison
  create/start/stop, mounts, rctl over `SPARVERIUS/2`
  JAIL_ENSURE/JAIL_REMOVE/JAIL_STATUS); stelleri owns the
  configuration and fails the commit plainly when sparverius
  is absent or refuses. The sparverius side of the IPC is
  specified in `docs/sparverius-ipc.md` and not yet implemented
  there, so lifecycle commits currently fail with its
  unsupported/absent refusal rather than being emulated.

- `stelleri-vm@2026-12-27.yang` - bhyve guests: cpus,
  memory-mib, firmware/bootrom, uuid, restart policy, depends,
  disks (file/zvol/device, format, readonly, boot), network
  devices (model, host-interface, mac-address), console,
  framebuffer, PCI passthrough, supervisor state. Reason:
  same 2026-12-27 check -- no virtual-machine/hypervisor/guest
  module in IETF/IANA/OpenConfig/IEEE catalogs;
  `ietf-logical-network-element` has no guest CPU/memory/disk
  model, `ietf-hardware`/openconfig-platform are physical
  inventory, `ietf-system` is the host. Boundary: sparverius
  owns the bhyve process and VM instance (VM_ENSURE/VM_REMOVE/
  VM_STATUS); stelleri owns the configuration and reconciles
  host interfaces guests attach to. No VNC password leaf (no
  cleartext secrets in the datastore).

- `stelleri-zfs@2026-12-27.yang` - pools (enabled/imported,
  create + vdev layout, altroot, cachefile, scrub), datasets
  (filesystem/volume, mountpoint, quota/reservation,
  compression, atime/readonly/exec/setuid/snapdir, recordsize,
  volsize/refreservation, one-shot rollback-snapshot),
  snapshots (recursive, hold), supervisor state. Reason: same
  2026-12-27 check -- no ZFS/pool/dataset/snapshot or general
  storage-volume YANG module in the catalogs; `ietf-hardware`/
  openconfig-platform model a disk as a component, not a pool.
  Applier: the sparverius IPC (ZFS_POOL_ENSURE/ZFS_*_REMOVE/
  ZFS_POOL_STATUS), not libzfs in stellerid (private unstable
  API; pool import/mount sequencing belongs with PID 1) and
  never the zpool/zfs commands. Destructive operations are
  explicit: pool creation needs create=true plus a vdev
  layout, destroy-on-remove must already be committed before
  the deleting commit, otherwise removal only forgets.

- `stelleri-system@2026-12-27.yang` - augments `ietf-system`
  (RFC 7317, which covers hostname/timezone/NTP/DNS and is used
  for those) with GPS device config and fix state. Reason:
  checked 2026-12-27; `ietf-geo-location` (RFC 9179) is
  grouping-only with no container/device/fix state,
  `ietf-system` location is an admin string, and no
  OpenConfig/IEEE GNSS model exists. NTP/DNS are applied over
  the chronyd command socket / unbound control socket;
  stellerid manages no daemon config files. Unbound bootstrap
  is settled, not decision-pending: unbound cannot start
  socket-only (it needs a config file naming its control
  interface first), so the static bootstrap config shipped
  with the service -- installed once, identical on every host,
  never generated or rewritten by stelleri -- is the accepted
  mechanism, and all DNS configuration after that is the root
  forward zone over the control socket. Chrony iburst and the
  pool/server distinction are add-time only with no readback,
  so stelleri tracks what it applied and reports that;
  gpsd fixes are read with ?POLL plus the WATCH stream under
  one total deadline.

The daemon never reads modules from the host: `SchemaContext` disables the
default search dirs and current-working-directory search, and only searches
these directories.

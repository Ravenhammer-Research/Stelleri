# Bundled YANG modules

- `ietf/` - IETF modules copied from the FreeBSD yang package
  (`/usr/local/share/yang/modules/yang/standard/ietf/RFC`), latest revisions
  relevant to interfaces, routing, network instances, ACLs and NETCONF.
  Exception: `ietf-inet-types@2025-12-22` and `ietf-yang-types@2025-12-22`
  are the exact RFC 9911 texts (RFC 9911 obsoletes RFC 6991); the same
  revisions also ship in `libyang/`. `ietf-ethertypes@2019-03-04`
  (RFC 8519) is bundled because `ietf-packet-fields` imports it for the
  ACL `ethertype` leaf, but Ethernet-header ACL matching is not
  implemented: the `match-on-eth`/`eth`/`mixed-eth-*` features are not
  advertised and the firewall plugin rejects `eth` match leaves.
  Hardware (`ietf-hardware`/`iana-hardware`, RFC 8348; the
  `ietf-hardware-state` appendix module is deprecated) and network
  topology (`ietf-network`/`ietf-network-topology`, RFC 8345;
  `ietf-l3-unicast-topology`, RFC 8346) are deliberately not bundled:
  nothing populates them. Kernel routes are operational data under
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
- `libyang/` - libyang's internal modules (same revision as the vendored
  libyang in `3rdparty/libyang/modules`). They are required by the libyang
  context itself (for example `ietf-yang-semver`).
Local modules (namespace `urn:stelleri:params:xml:ns:yang:<module>`),
each holding only the FreeBSD mechanism no standard module models:

- `stelleri-if-type@2026-12-27.yang` - interface type identities for the
  FreeBSD clone drivers with no `iana-if-type` identity (`epair`, `tap`,
  `tun`, `gif`); values of the standard `ietf-interfaces:type` leaf.
- `stelleri-interfaces@2026-12-27.yang` - augments `ietf-interfaces`:
  `managed`, `clone-type`, VLAN `parent-interface`/`vlan-id`, `media`,
  `media-options`, `capabilities`, and the `media-state` /
  `capability-state` operational containers.
- `stelleri-routing@2026-12-27.yang` - augments `ietf-routing`: the
  control-plane-protocol `network-instance` leaf, the RIB `fib` leaf, and
  the route `flags` leaf. Kernel routes themselves are operational data
  under `/ietf-routing:routing/ribs/rib/routes` (RFC 8349), observed via
  yang-push (RFC 8641); there is no local route container or
  route-change notification.
- `stelleri-network-instance@2026-12-27.yang` - augments
  `ietf-network-instance`: the `fib-root` root-type case and the `fib`
  leaf.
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
  entries of type `iana-if-type:ieee80211`: station desired networks
  (SSID, security mode reusing the `openconfig-wifi-mac` opmode names
  OPEN/WPA2_PERSONAL/WPA3_SAE/WPA3_2_SAE_TRANSITION/WPA2_ENTERPRISE/
  WPA3_ENTERPRISE/ENHANCED_OPEN, passphrase, EAP supplicant fields,
  priority/hidden/BSSID pin/frequency list/PMF), the net80211
  roaming/power-save/background-scan knobs, and operational
  association state + scan results. This is exactly the FreeBSD
  net80211 ioctl + wpa_supplicant control-socket surface; no standard
  module above models it.

The daemon never reads modules from the host: `SchemaContext` disables the
default search dirs and current-working-directory search, and only searches
these directories.

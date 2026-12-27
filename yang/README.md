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
- `iana/` - IANA modules (`iana-if-type`, `iana-routing-types`).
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

The daemon never reads modules from the host: `SchemaContext` disables the
default search dirs and current-working-directory search, and only searches
these directories.

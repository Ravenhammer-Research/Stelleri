# Bundled YANG modules

- `ietf/` - IETF modules copied from the FreeBSD yang package
  (`/usr/local/share/yang/modules/yang/standard/ietf/RFC`), latest revisions
  relevant to interfaces, routing, network instances, ACLs and NETCONF.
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
- `stelleri@2026-12-13.yang` - local augments binding standard models to
  FreeBSD objects (FIB per network instance, ipfw set per ACL, managed flag per
  interface).

The daemon never reads modules from the host: `SchemaContext` disables the
default search dirs and current-working-directory search, and only searches
these directories.

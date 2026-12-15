# netrepo

A sysrepo-style YANG configuration datastore and NETCONF server for FreeBSD
system networking, written in C++26.

netrepo stores configuration described by IETF and IANA YANG models and applies
it to the running system through kernel interfaces only: `ioctl(2)`, the
`PF_ROUTE` routing socket, and the `ipfw` control socket. It never forks,
executes, or pipes to external programs (`ifconfig`, `route`, `ipfw` and friends
are not used).

## Status

| Area | State |
| --- | --- |
| YANG datastore (running/candidate/startup, locks, edit-config, commit, discard, persistence) | working |
| Operational datastore (per-module ownership, NMDA edit-data/get-data, plugin state, yang-library) | working |
| NETCONF over SSH (get, get-config, get-data, edit-config, edit-data, commit, discard, validate, lock/unlock, copy-config) | working subset |
| Interfaces plugin (`ietf-interfaces`, `ietf-ip`) via ioctl | working |
| Routing plugin (`ietf-routing` static routes) via `PF_ROUTE` | working |
| Firewall plugin (`ietf-access-control-list`) via ipfw | working |
| Operational data | interfaces only |
| NACM enforcement | protocol-operation, data-node and notification rules |
| Schema-mount `vrf-root` | not yet (use `netrepo:fib-root`) |

See `TODO.md` for the full list.

## Architecture

```
3rdparty/        vendored dependencies (git subtrees)
yang/            IETF/IANA/libyang/libnetconf2 models + netrepo augmentations
src/core/        schema context, datastore, sessions, subscriptions
src/netconf/     NETCONF server built on libnetconf2
src/kernel/      no-exec kernel layer (ioctl, routing socket, ipfw socket)
src/plugins/     interfaces, routing and firewall providers
src/daemon/      netrepod entry point
tests/           GoogleTest unit tests and opt-in privileged tests
rc.d/            FreeBSD service script example
```

The datastore keeps libyang data trees for `running`, `candidate` and
`startup`. Sessions edit the candidate through NETCONF `edit-config`; `commit`
validates it and reconciles the candidate into the kernel through the plugins.
A failed plugin aborts the commit and the running datastore is left unchanged.
Plugins are reconciliation-oriented: they receive the whole candidate tree and
the previously running tree, so they can remove only state they created.

The plugin mapping:

| YANG | FreeBSD mechanism |
| --- | --- |
| `ietf-interfaces:interfaces/interface` | `SIOCSIFFLAGS`, `SIOCSIFMTU`, `SIOCSIFDESCR` |
| `ietf-ip:ipv4/ipv6 address` | `SIOCAIFADDR`, `SIOCAIFADDR_IN6`, `SIOCDIFADDR*` |
| `ietf-network-instance:network-instance` + `netrepo:fib` | FIB number; `SIOCSIFFIB` for interfaces bound to it |
| `ietf-routing` static routes | `PF_ROUTE` (`RTM_ADD`/`RTM_DELETE`) per FIB |
| `ietf-access-control-list` + `netrepo:ipfw-set` | ipfw rule set via `IP_FW3` sockopts |

## Building

Requirements: FreeBSD 15/16, Clang 18+ (C++26), CMake 3.31+, Ninja,
pkg-config, PCRE2, OpenSSL and libssh.

```sh
cmake --preset default
cmake --build --preset default
```

The four dependencies are built from `3rdparty/` as part of the same CMake
tree; nothing is installed system-wide. GoogleTest is needed for the test
build.

## Running

As root (kernel configuration needs it):

```sh
netrepod \
  --data-dir /var/lib/stelleri \
  --ssh-address 0.0.0.0 --ssh-port 830 \
  --ssh-hostkey /usr/local/etc/netrepo/ssh_host_rsa_key \
  --ssh-user admin \
  --ssh-authorized-keys '/home/%u/.ssh/authorized_keys'
```

All persistent data lives under `--data-dir` (default `/var/lib/stelleri`):
`startup.json` and an `operational/` directory with one JSON file per module. `--startup FILE` overrides just the
startup datastore path. `--no-netconf` runs the datastore without a NETCONF
listener. The SSH host key
must be RSA or ECDSA (libssh limitation); Ed25519 host keys are rejected.

For development on a non-root account, use a high port and a temporary
datastore:

```sh
netrepod --no-netconf --startup /tmp/netrepo.json
```

The `rc.d/netrepod` script shows the rc.conf integration.

## Configuring

Everything is configured over NETCONF (or through the C++ `Datastore` API).

### Interfaces

```xml
<edit-config>
  <target><candidate/></target>
  <config>
    <interfaces xmlns="urn:ietf:params:xml:ns:yang:ietf-interfaces">
      <interface>
        <name>em0</name>
        <type xmlns:ianaift="urn:ietf:params:xml:ns:yang:iana-if-type">ianaift:ethernetCsmacd</type>
        <enabled>true</enabled>
        <description>uplink</description>
        <ipv4 xmlns="urn:ietf:params:xml:ns:yang:ietf-ip">
          <address><ip>192.0.2.10</ip><prefix-length>24</prefix-length></address>
        </ipv4>
      </interface>
    </interfaces>
  </config>
</edit-config>
```

Interfaces that do not exist can be created from clone drivers with
`netrepo:clone-type` (for example `vlan` or `epair`); VLANs also take
`netrepo:parent-interface` and `netrepo:vlan-id`.

`netrepo:managed` (default `true`) controls whether netrepo owns an
interface. Addresses removed from the YANG tree are removed from the kernel
only if they were present in the previously committed configuration.

Physical media and capabilities use ifconfig(8) notation:

```xml
<interface>
  <name>em0</name>
  ...
  <media xmlns="urn:netrepo:params:xml:ns:yang:netrepo">1000baseT</media>
  <media-options xmlns="urn:netrepo:params:xml:ns:yang:netrepo">full-duplex</media-options>
  <capabilities xmlns="urn:netrepo:params:xml:ns:yang:netrepo">rxcsum</capabilities>
  <capabilities xmlns="urn:netrepo:params:xml:ns:yang:netrepo">-tso4</capabilities>
</interface>
```

`media` and `media-options` map to `SIOCSIFMEDIA` (a leading `-` clears an
option); the interface is briefly disabled when the media changes because the
kernel only accepts it while down. `capabilities` maps to `SIOCSIFCAP`, where a
leading `-` disables a capability. The operational datastore reports the
kernel's view in `netrepo:media-state` and `netrepo:capability-state`.

### Network instances and routing

```xml
<network-instances xmlns="urn:ietf:params:xml:ns:yang:ietf-network-instance">
  <network-instance>
    <name>red</name>
    <netrepo:fib-root xmlns:netrepo="urn:netrepo:params:xml:ns:yang:netrepo"/>
    <netrepo:fib xmlns:netrepo="urn:netrepo:params:xml:ns:yang:netrepo">10</netrepo:fib>
  </network-instance>
</network-instances>
```

Both root styles work: `vrf-root`/`vsi-root`/`vv-root` use schema mount, while
`fib-root` is netrepo's own case that declares a FIB-backed instance without
mounting anything. Mount mode (inline or shared-schema) comes from
`ietf-yang-schema-mount` operational data, exactly as in sysrepo; for shared
mounts the operational data must also contain the `ietf-yang-library` subtree
below the mount point. netrepo creates shared contexts from that data before
parsing configuration. Mounted routing and interface
data below `vrf-root` is applied to that instance's FIB; mounted ACLs use the
`netrepo:firewall-set` of the network instance. Interface binding also works globally via `netrepo:network-instance`
under `ietf-interfaces:interface`.

Static routes live below `ietf-routing:routing/control-plane-protocols`.
`netrepo:network-instance` on a control-plane protocol selects the FIB from
the matching network instance (default FIB 0):

```xml
<routing xmlns="urn:ietf:params:xml:ns:yang:ietf-routing">
  <control-plane-protocols>
    <control-plane-protocol>
      <type xmlns:rt="urn:ietf:params:xml:ns:yang:ietf-routing">rt:static</type>
      <name>static</name>
      <netrepo:network-instance xmlns:netrepo="urn:netrepo:params:xml:ns:yang:netrepo">red</netrepo:network-instance>
      <static-routes>
        <ipv4 xmlns="urn:ietf:params:xml:ns:yang:ietf-ipv4-unicast-routing">
          <route>
            <destination-prefix>198.51.100.0/24</destination-prefix>
            <next-hop><next-hop-address>192.0.2.1</next-hop-address></next-hop>
          </route>
        </ipv4>
      </static-routes>
    </control-plane-protocol>
  </control-plane-protocols>
</routing>
```

### Firewall

ACLs are mapped to ipfw rule sets. `netrepo:ipfw-set` is mandatory for an ACL
to be applied, and netrepo owns that set: it is flushed and rebuilt on every
relevant commit. Do not point it at a set that contains rules managed by
anything else.

```xml
<acls xmlns="urn:ietf:params:xml:ns:yang:ietf-access-control-list">
  <acl>
    <name>wan-in</name>
    <type xmlns:acl="urn:ietf:params:xml:ns:yang:ietf-access-control-list">acl:ipv4-acl-type</type>
    <ipfw-set xmlns="urn:netrepo:params:xml:ns:yang:netrepo">10</ipfw-set>
    <aces>
      <ace>
        <name>allow-ssh</name>
        <matches>
          <l3><ipv4>
            <protocol>6</protocol>
            <destination-ipv4-network>192.0.2.10/32</destination-ipv4-network>
          </ipv4></l3>
          <l4><tcp>
            <destination-port><port>22</port></destination-port>
          </tcp></l4>
        </matches>
        <actions>
          <forwarding xmlns:acl="urn:ietf:params:xml:ns:yang:ietf-access-control-list">acl:accept</forwarding>
        </actions>
      </ace>
    </aces>
  </acl>
</acls>
```

Supported ACE fields: IPv4/IPv6 protocol, source/destination prefix, TCP/UDP
source/destination port ranges (or `operator eq` with a single port), and the
`accept`/`drop`/`reject` forwarding actions plus logging. Other match fields
are ignored for now.

`ietf-access-control-list:acls/attachment-points` binds an ACL to an interface
direction (requires the `interface-attachment` feature): an ACL listed under
`ingress` gets `in` rules, one under `egress` gets `out` rules, and an ACL
attached to both is emitted twice. Unattached ACLs are applied without a
direction, as before. The attachment is resolved from the same configuration
tree as the ACL, including mounted ACLs below `vrf-root`.

## Notifications

The daemon listens on a `PF_ROUTE` socket (needs root) and turns kernel
route/address/interface events into `netrepo:route-change` notifications.
Sessions subscribe with the RFC 5277 `create-subscription` operation; the
server advertises the notification capability. Subtree filters on the
subscription are applied to each notification, and NACM notification rules are
enforced per subscriber. `startTime`/`stopTime` replay from a bounded in-memory
log. Subtree and XPath filters are both supported on subscriptions; XPath
filters are validated at subscribe time and must select a notification.

Committed configuration changes are also announced as
`ietf-netconf-notifications:netconf-config-change` notifications, generated
from the datastore diff before the `done` event of the commit, like sysrepo
does. Inside the daemon, `Datastore::subscribeModuleChange()` delivers
sysrepo-style module change events (`Update`, `Change`, `Done`, `Abort`) with
the `ModInfo` of the operation: subscriptions are per module and datastore,
can be filtered by XPath and are ordered by priority, and a `Change` callback
may veto the transaction. Callbacks run outside the datastore lock.

## YANG modules

Bundled under `yang/`: `ietf-interfaces`, `ietf-ip`, `ietf-routing`,
`ietf-ipv4-unicast-routing`, `ietf-ipv6-unicast-routing`,
`ietf-network-instance`, `ietf-access-control-list`, `ietf-packet-fields`,
NETCONF/NMDA/datastore/yang-library modules, `iana-if-type`,
`iana-routing-types`, the modules required by libyang and libnetconf2,
`netrepo@2026-12-13.yang` with the local augmentations and the
`route-change` notification, and `netrepo-notifications@2026-12-13.yang`
(the RFC 5277 subscription RPC). The daemon never reads
modules from the host: it disables libyang's default search paths and searches
only the bundled directories.

## Dependencies

All dependencies are git subtrees, never submodules, pinned to upstream tags:

| Directory | Upstream | Tag |
| --- | --- | --- |
| `3rdparty/libyang` | CESNET/libyang | v6.4.13 |
| `3rdparty/libnetconf2` | CESNET/libnetconf2 | v4.6.4 |
| `3rdparty/libyang-cpp` | CESNET/libyang-cpp | v12 |
| `3rdparty/libnetconf2-cpp` | CESNET/libnetconf2-cpp | v6 |

Update one with:

```sh
git subtree pull --prefix=3rdparty/libyang https://github.com/CESNET/libyang.git vNEW --squash
```

Note: libnetconf2-cpp upstream binds only the NETCONF client. The server in
`src/netconf/` is our own RAII wrapper over libnetconf2's C server API.

## Testing

```sh
ctest --test-dir build --output-on-failure
```

Privileged kernel tests (they add and remove a loopback address, a route and
an ipfw set) run only when explicitly enabled as root:

```sh
sudo NETREPO_PRIVILEGED_TESTS=1 ./build/tests/netrepo-privileged-tests
```

## Security notes

- NETCONF access is gated by SSH public-key authentication only.
- NACM protocol-operation, data-node read/write and notification rules are
  enforced when NACM is configured.
- The daemon needs root for kernel configuration; it currently does not drop
  privileges.
- The ipfw plugin flushes the configured set on every relevant commit.

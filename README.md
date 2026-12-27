# stelleri

A sysrepo-style YANG configuration datastore and NETCONF server for FreeBSD
system networking, written in C++26.

stelleri stores configuration described by IETF and IANA YANG models and applies
it to the running system through kernel interfaces only: `ioctl(2)`, the
`PF_ROUTE` routing socket, and the `ipfw` control socket. It never forks,
executes, or pipes to external programs (`ifconfig`, `route`, `ipfw` and friends
are not used). The `shrike` CLI in `addons/shrike` drives instances over the
daemon's NETCONF UNIX socket.

## Status

| Area | State |
| --- | --- |
| YANG datastore (running/candidate/startup, locks, edit-config, commit, discard, persistence) | working |
| Operational datastore (per-module ownership, NMDA edit-data/get-data, plugin state, yang-library) | working |
| NETCONF over a UNIX socket (get, get-config, get-data, edit-config, edit-data, commit, discard, validate, lock/unlock, copy-config) | working subset |
| Interfaces plugin (`ietf-interfaces`, `ietf-ip`) via ioctl | working |
| Routing plugin (`ietf-routing` static routes) via `PF_ROUTE` | working |
| Firewall plugin (`ietf-access-control-list`) via ipfw | working |
| LLDP plugin (`openconfig-lldp`) via the vendored lldpd daemon | working |
| Operational data | interfaces, ACL statistics and kernel routes |
| NACM enforcement | protocol-operation, data-node and notification rules (wheel administers by default) |
| shrike CLI (modes, completion, commit of interface settings, LLDP discovery) | working |
| Schema-mount `vrf-root` | not yet (use `stelleri:fib-root`) |

See `TODO.md` for the full list.

## Architecture

```
3rdparty/        vendored dependencies (git subtrees)
addons/shrike/   shrike, the CLI shell (Python, own vendored dependencies)
addons/cpython/  CPython bindings for the stelleri client
yang/            IETF/IANA/OpenConfig/libyang/libnetconf2 models + stelleri augmentations
src/core/        schema context, datastore, sessions, subscriptions
src/netconf/     NETCONF server built on libnetconf2
src/kernel/      no-exec kernel layer (ioctl, routing socket, ipfw socket)
src/plugins/     interfaces, routing and firewall providers
src/client/      client-side NETCONF session and LLDP discovery
src/daemon/      stellerid entry point
tests/           GoogleTest unit tests and opt-in privileged tests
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
| `ietf-network-instance:network-instance` + `stelleri:fib` | FIB number; `SIOCSIFFIB` for interfaces bound to it |
| `ietf-routing` static routes | `PF_ROUTE` (`RTM_ADD`/`RTM_DELETE`) per FIB |
| `ietf-access-control-list` + `stelleri:ipfw-set` | ipfw rule set via `IP_FW3` sockopts |

## Building

Requirements: FreeBSD 15/16, Clang 18+ (C++26), CMake 3.31+, Ninja, and
GoogleTest for the test build. Python 3.9+ with development files enables the
CPython bindings (`STELLERI_BUILD_PYTHON`, on by default).

```sh
cmake --preset default
cmake --build --preset default
```

Presets: `default` (Debug), `release`, `asan` (AddressSanitizer/UBSan).

Every dependency is a git subtree built as part of the same CMake tree;
nothing is installed system-wide.

## Running

As root (kernel configuration needs it):

```sh
stellerid
```

By default the daemon stores data under `/var/lib/stelleri` and listens on the
UNIX socket `/var/run/stelleri/netconf.sock`. Flags:

- `--yang-dir DIR` - YANG module directory
- `--data-dir DIR` - directory for startup/operational data (default `/var/lib/stelleri`)
- `--startup FILE` - override the startup datastore path
- `--no-netconf` - do not start the NETCONF server
- `--unix-socket PATH` - NETCONF UNIX socket (default `/var/run/stelleri/netconf.sock`)
- `--no-unix-socket` - disable the NETCONF UNIX socket
- `--max-sessions N` - maximum concurrent NETCONF sessions (0 = unlimited)
- `--idle-timeout SECONDS` - terminate idle NETCONF sessions (0 = disabled)

All persistent data lives under `--data-dir`: `startup.json` and an
`operational/` directory with one JSON file per module.

The CLI connects to the same socket:

```sh
shrike                      # from addons/shrike, or the installed launcher
shrike --socket /var/run/stelleri/netconf.sock
```

For development on a non-root account, skip the NETCONF listener and use a
temporary datastore:

```sh
stellerid --no-netconf --startup /tmp/stelleri.json
```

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
`stelleri:clone-type` (for example `vlan` or `epair`); VLANs also take
`stelleri:parent-interface` and `stelleri:vlan-id`.

`stelleri:managed` (default `true`) controls whether stelleri owns an
interface. Addresses removed from the YANG tree are removed from the kernel
only if they were present in the previously committed configuration.

Physical media and capabilities use ifconfig(8) notation:

```xml
<interface>
  <name>em0</name>
  ...
  <media xmlns="urn:stelleri:params:xml:ns:yang:stelleri">1000baseT</media>
  <media-options xmlns="urn:stelleri:params:xml:ns:yang:stelleri">full-duplex</media-options>
  <capabilities xmlns="urn:stelleri:params:xml:ns:yang:stelleri">rxcsum</capabilities>
  <capabilities xmlns="urn:stelleri:params:xml:ns:yang:stelleri">-tso4</capabilities>
</interface>
```

`media` and `media-options` map to `SIOCSIFMEDIA` (a leading `-` clears an
option); the interface is briefly disabled when the media changes because the
kernel only accepts it while down. `capabilities` maps to `SIOCSIFCAP`, where a
leading `-` disables a capability. The operational datastore reports the
kernel's view in `stelleri:media-state` and `stelleri:capability-state`.

### Network instances and routing

```xml
<network-instances xmlns="urn:ietf:params:xml:ns:yang:ietf-network-instance">
  <network-instance>
    <name>red</name>
    <stelleri:fib-root xmlns:stelleri="urn:stelleri:params:xml:ns:yang:stelleri"/>
    <stelleri:fib xmlns:stelleri="urn:stelleri:params:xml:ns:yang:stelleri">10</stelleri:fib>
  </network-instance>
</network-instances>
```

Both root styles work: `vrf-root`/`vsi-root`/`vv-root` use schema mount, while
`fib-root` is stelleri's own case that declares a FIB-backed instance without
mounting anything. Mount mode (inline or shared-schema) comes from
`ietf-yang-schema-mount` operational data, exactly as in sysrepo; for shared
mounts the operational data must also contain the `ietf-yang-library` subtree
below the mount point. stelleri creates shared contexts from that data before
parsing configuration. Mounted routing and interface
data below `vrf-root` is applied to that instance's FIB; mounted ACLs use the
`stelleri:firewall-set` of the network instance. Interface binding also works globally via the standard
`ietf-network-instance:bind-ni-name` leaf under `ietf-interfaces:interface`.

Static routes live below `ietf-routing:routing/control-plane-protocols`.
`stelleri:network-instance` on a control-plane protocol selects the FIB from
the matching network instance (default FIB 0):

```xml
<routing xmlns="urn:ietf:params:xml:ns:yang:ietf-routing">
  <control-plane-protocols>
    <control-plane-protocol>
      <type xmlns:rt="urn:ietf:params:xml:ns:yang:ietf-routing">rt:static</type>
      <name>static</name>
      <stelleri:network-instance xmlns:stelleri="urn:stelleri:params:xml:ns:yang:stelleri">red</stelleri:network-instance>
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

ACLs are mapped to ipfw rule sets. `stelleri:ipfw-set` is mandatory for an ACL
to be applied, and stelleri owns that set: it is flushed and rebuilt on every
relevant commit. Do not point it at a set that contains rules managed by
anything else.

```xml
<acls xmlns="urn:ietf:params:xml:ns:yang:ietf-access-control-list">
  <acl>
    <name>wan-in</name>
    <type xmlns:acl="urn:ietf:params:xml:ns:yang:ietf-access-control-list">acl:ipv4-acl-type</type>
    <ipfw-set xmlns="urn:stelleri:params:xml:ns:yang:stelleri">10</ipfw-set>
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
route/address/interface events into `stelleri:route-change` notifications.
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
`iana-routing-types`, the OpenConfig LLDP model and its imports under
`openconfig/`, the modules required by libyang and libnetconf2,
`stelleri@2026-12-13.yang` with the local augmentations and the
`route-change` notification, and `stelleri-notifications@2026-12-13.yang`
(the RFC 5277 subscription RPC). The daemon never reads
modules from the host: it disables libyang's default search paths and searches
only the bundled directories.

## LLDP

LLDP is provided by the vendored lldpd daemon, which is built from
`3rdparty/lldpd` by CMake (`cmake/Lldpd.cmake`) and installed next to
`stellerid`; the `lldpd.service` unit runs it. Building both sides from the
same tree matters: lldpd's control protocol marshals C structs, so the
client library and the daemon must never come from different versions.

Configuration follows the OpenConfig model (`openconfig-lldp`). The
`LldpPlugin` reconciles `/lldp` into lldpd's control socket: `enabled`
pauses/resumes the daemon, `hello-timer` is the transmit interval, `ttl`
becomes interval × hold, `system-name`/`system-description` override the
advertised values (with no configured description the daemon advertises
`Stelleri`), and per-interface `enabled` leaves become lldpd's interface
pattern. Note that an LLDP interface entry's name is a leafref into
`openconfig-interfaces`, so that entry must be configured too; shrike's
`protocols lldp interface …` / `set protocols lldp …` commands create it
automatically. Effective values are reported back under `/lldp/state`.

In shrike, `show instances` discovers peer Stelleri instances over LLDP
(locally, through lldpd), independently of the NETCONF session.

## Dependencies

All dependencies are git subtrees, never submodules, pinned to upstream tags:

| Directory | Upstream | Tag |
| --- | --- | --- |
| `3rdparty/libyang` | CESNET/libyang | v6.4.13 |
| `3rdparty/libnetconf2` | CESNET/libnetconf2 | v4.6.4 |
| `3rdparty/libyang-cpp` | CESNET/libyang-cpp | v12 |
| `3rdparty/libnetconf2-cpp` | CESNET/libnetconf2-cpp | v6 |
| `3rdparty/lldpd` | lldpd/lldpd | 1.0.23 |
| `3rdparty/libevent` | libevent/libevent | release-2.1.13-stable |
| `3rdparty/xxhash` | Cyan4973/xxHash | v0.8.4 |
| `3rdparty/libcbor` | PJK/libcbor | v0.15.1 |
| `3rdparty/pcre2` | PCRE2Project/pcre2 | pcre2-10.50 |
| `addons/cpython/3rdparty/pybind11` | pybind/pybind11 | v3.1.0 |
| `addons/shrike/3rdparty/prompt_toolkit` | prompt-toolkit/python-prompt-toolkit | 3.0.53 |
| `addons/shrike/3rdparty/wcwidth` | jquast/wcwidth | 0.2.14 |
| `addons/shrike/3rdparty/rich` | Textualize/rich | v15.0.0 |

Update one with:

```sh
git subtree pull --prefix=3rdparty/libyang https://github.com/CESNET/libyang.git vNEW --squash
```

Note: libnetconf2-cpp upstream binds only the NETCONF client. The server in
`src/netconf/` is our own RAII wrapper over libnetconf2's C server API.
libnetconf2 is built with SSH/TLS enabled (`ENABLE_SSH_TLS=ON`, PAM on,
OpenSSL backend forced) and carries a local DTLS-over-SCTP transport
(`NC_TI_SCTP_DTLS`; plain SCTP removed by policy): the daemon serves NETCONF on
its UNIX socket plus optional DTLS-over-SCTP listeners (`--sctp` with
`--dtls-cert/--dtls-key/--dtls-ca`). DTLS clients authenticate with
certificates and optionally a PAM password. libssh/libcurl/OpenSSL are runtime
dependencies of the installed binaries.

Before `git subtree pull`ing `3rdparty/libnetconf2`, preserve the local
SCTP/DTLS delta (upstream it or convert it to a patch series); do not lose the
transport patches during the pull.

Edits are built as libyang data trees everywhere (client, plugins,
notifications) and serialized by libyang only at protocol boundaries; no
code hand-assembles XML text.

## Testing

```sh
ctest --preset default
```

The shrike unit tests run separately:

```sh
python3 -m unittest discover -s addons/shrike/tests
```

Privileged kernel tests (they add and remove a loopback address, a route and
an ipfw set) run only when explicitly enabled as root:

```sh
sudo STELLERI_PRIVILEGED_TESTS=1 ./build/tests/stelleri-privileged-tests
```

## Security notes

- The NETCONF socket is local only (`/var/run/stelleri/netconf.sock`,
  mode 0660); the connecting process's name is sent before the hello and
  mapped by libnetconf2's UNIX user mapping. There is no network listener.
- NACM protocol-operation, data-node read/write and notification rules are
  enforced when NACM is configured. Members of the `wheel` group are
  permitted by a built-in default rule-list (explicit rules still win), so
  administrators cannot lock themselves out with the default-deny policy.
  Persisted datastores keep only explicitly set leaves, so implicit NACM
  defaults never turn into enforcing configuration on reload.
- The daemon needs root for kernel configuration; it currently does not drop
  privileges. lldpd runs with privilege separation (`_lldpd` user).
- The ipfw plugin flushes the configured set on every relevant commit.

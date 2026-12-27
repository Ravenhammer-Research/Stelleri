# stelleri

A sysrepo-style YANG configuration datastore and NETCONF server for FreeBSD
system networking, written in C++26.

stelleri stores configuration described by IETF and IANA YANG models and applies
it to the running system through kernel interfaces only: `ioctl(2)`, the
`PF_ROUTE` routing socket, and the `ipfw` control socket. It never forks,
executes, or pipes to external programs (`ifconfig`, `route`, `ipfw` and friends
are not used). The `shrike` CLI in `addons/shrike` drives instances over the
daemon's NETCONF UNIX socket, or over DTLS-over-SCTP when the daemon is
started with `--sctp` (see Running). SSH endpoints will never be
implemented, and plain (unencrypted) SCTP does not exist.

## Status

| Area | State |
| --- | --- |
| YANG datastore (running/candidate/startup, locks, edit-config, commit, discard, persistence) | working |
| Operational datastore (per-module ownership, NMDA edit-data/get-data, plugin state, yang-library) | working |
| NETCONF over a UNIX socket (get, get-config, get-data, edit-config, edit-data, commit, discard, validate, lock/unlock, copy-config) | working subset |
| NETCONF over DTLS-over-SCTP (`--sctp`, mutual certificates, optional PAM password; no SSH, no plain SCTP) | working, not yet sign-off tested over the network |
| Subscriptions (RFC 8639 subscribed-notifications, RFC 8641 yang-push) | working subset |
| Interfaces plugin (`ietf-interfaces`, `ietf-ip`) via ioctl | working |
| Routing plugin (`ietf-routing` static routes) via `PF_ROUTE` | working |
| Firewall plugin (`ietf-access-control-list`) via ipfw | working |
| LLDP plugin (`openconfig-lldp`) via the vendored lldpd daemon | working |
| System plugin (`ietf-system`: hostname, timezone, DNS resolver, NTP servers) via sethostname(3) and atomic file replacement | working subset (see below) |
| Hardware plugin (`ietf-hardware`/`iana-hardware` inventory) via libdevinfo and hw.* sysctls | implemented 2026-12-27, tests not run |
| Wireless plugin (`stelleri-wireless`: parent radios, wlan VAPs, station networks) via net80211 ioctls and the wpa_supplicant control socket | implemented 2026-12-27, tests not run; hostap not vendored as a subtree yet |
| Netgraph plugin (`stelleri-netgraph`: nodes, hook connections, typed per-type parameters) via the netgraph control socket | implemented 2026-12-27, tests not run |
| VNET plugin (`stelleri-vnet`: bindings to existing vnet jails, interface loans, epair pairs; no jail lifecycle) via jail(2) parameters and interface moves | implemented 2026-12-27, tests not run |
| Operational data | interfaces (incl. media/capability state), neighbors, ACL statistics, kernel routes under `ietf-routing` RIBs, LLDP neighbors, `ietf-system` platform/clock/hostname/timezone/DNS/NTP state, yang-library |
| NACM enforcement | protocol-operation, data-node and notification rules (wheel administers by default) |
| shrike CLI (modes, completion, one unified grammar with `set`/`delete` path forms, commit of interface settings, LLDP discovery and configuration, UNIX or DTLS/SCTP transport) | working |
| Schema-mount | `vrf-root` works in plugins; `vsi-root`/`vv-root` registered in core, not implemented end-to-end; `stelleri-network-instance:fib-root` is the unmounted FIB case |

See `TODO.md` for the full list.

## Architecture

```
3rdparty/        vendored dependencies (git subtrees)
addons/shrike/   shrike, the CLI shell (Python, own vendored dependencies)
addons/cpython/  CPython bindings for the stelleri client
yang/            IETF/IANA/OpenConfig/libyang/libnetconf2 models + the split
                 stelleri-* modules (if-type/interfaces/routing/
                 network-instance/ipfw, sctp-server)
src/core/        schema context, datastore, NACM, schema mount, yang-library
src/netconf/     NETCONF server built on libnetconf2; sessions and subscriptions
src/kernel/      no-exec kernel layer (ioctl, routing socket, ipfw socket,
                 neighbor socket, lldpd control socket)
src/plugins/     system, interfaces, routing, firewall and LLDP providers
src/client/      client-side NETCONF session and LLDP instance discovery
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
| `ietf-network-instance:network-instance` + `stelleri-network-instance:fib` | FIB number; `SIOCSIFFIB` for interfaces bound to it |
| `ietf-routing` static routes | `PF_ROUTE` (`RTM_ADD`/`RTM_DELETE`) per FIB |
| `ietf-access-control-list` + `stelleri-ipfw:ipfw-set` | ipfw rule set via `IP_FW3` sockopts |
| `ietf-interfaces` neighbors (`ietf-ip` neighbor entries) | ARP/NDP via the routing socket |
| `openconfig-lldp` | vendored lldpd daemon via its control socket |
| `ietf-system` hostname / timezone / DNS / NTP | `sethostname(3)`; tzsetup files (`/etc/localtime`, `/var/db/zoneinfo`); atomic `resolv.conf`/`ntp.conf` rewrites |
| `ietf-hardware` components | libdevinfo device tree + hw.* sysctls (operational; alias/asset-id/uri stored config) |
| `stelleri-wireless` radios/VAPs/networks | net80211 ioctls (clone params, radio config) + wpa_supplicant control socket |
| `stelleri-netgraph` nodes/connections | netgraph control socket (`NGM_MKPEER`/`NGM_NAME`/`NGM_CONNECT`/`NGM_RMHOOK`/`NGM_SHUTDOWN`, per-type control messages) |
| `stelleri-vnet` jail bindings/epair pairs | jail parameter reads (`jail_get`); interface loan/reclaim into an existing vnet jail; epair clone/destroy |

## Building

Requirements: FreeBSD 15/16, Clang 18+ (C++26), CMake 3.31+ and Ninja.
Two dependencies are taken from the system, not vendored: GoogleTest for
the test build, and Python 3.9+ with development files for the CPython
bindings (`STELLERI_BUILD_PYTHON`, on by default; skipped with a message
when Python is absent). Everything else is a git subtree (below), but
the installed binaries still link system runtime libraries: libssh,
libcurl, OpenSSL and PAM (see the SSH-never build coupling under
Dependencies). There is no non-FreeBSD build: the kernel and plugin
targets are built unconditionally and use FreeBSD APIs.

```sh
cmake --preset default
cmake --build --preset default
```

Presets: `default` (Ninja, Debug, clang, `build/`), `release`
(`CMAKE_BUILD_TYPE=Release`, `build-release/`, for packaged/daemon
builds) and `asan` (Debug + AddressSanitizer/UBSan with
`-fno-sanitize-recover=undefined`, so UB fails instead of printing and
passing, `build-asan/`). Each has matching build/test presets, e.g.
`cmake --preset asan && cmake --build --preset asan && ctest --preset asan`.

Every vendored dependency is a git subtree built as part of the same
CMake tree; nothing is installed system-wide by the build itself.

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
- `--sctp ADDR:PORT` - also listen for NETCONF over DTLS-over-SCTP on
  `ADDR:PORT` (`[IPv6]:PORT` for IPv6; `::` accepts IPv4-mapped
  associations too). Requires all three `--dtls-*` paths. This is the
  only network listener stellerid can open: there is no SSH endpoint
  and no plain SCTP.
- `--dtls-cert PATH` - DTLS server certificate PEM; it must name the
  host clients connect to (dNSName SAN, or iPAddress SAN for an IP
  literal)
- `--dtls-key PATH` - DTLS server private key PEM (checked against the
  certificate at startup)
- `--dtls-ca PATH` - CA PEM that client certificates must chain to; a
  client certificate must also name the username it logs in as
  (SAN, else CN)
- `--sctp-pam SERVICE` - additionally require a PAM password inside the
  DTLS tunnel, checked against this PAM service (e.g.
  `stelleri-netconf`); without it, certificate authentication only,
  and a client that sends a password anyway is rejected
- `--max-sessions N` - maximum concurrent NETCONF sessions (0 = unlimited)
- `--idle-timeout SECONDS` - terminate idle NETCONF sessions (0 = disabled)
- `--wait-online` - do not run the daemon; exit 0 once a running
  stellerid is serving NETCONF on the UNIX socket (daemon up; it does
  not inspect interfaces, addresses or routes)
- `--wait-timeout SECONDS` - `--wait-online` timeout (default: wait
  forever; bounding it is the service manager's job)
- `--help` - show usage

All persistent data lives under `--data-dir`: `startup.json` and an
`operational/` directory with one JSON file per module.

The CLI connects to the same socket, or to a DTLS/SCTP listener when
the `STELLERI_SCTP_DTLS` environment variable names one (with
`STELLERI_DTLS_CERT`/`STELLERI_DTLS_KEY`/`STELLERI_DTLS_CA` and
optionally `STELLERI_USERNAME`/`STELLERI_PASSWORD`):

```sh
shrike                      # from addons/shrike, or the installed launcher
shrike --socket /var/run/stelleri/netconf.sock
STELLERI_SCTP_DTLS=host.example:830 shrike
```

For development on a non-root account, skip the NETCONF listener and use a
temporary datastore:

```sh
stellerid --no-netconf --startup /tmp/stelleri.json
```

## Using shrike

shrike is the configuration CLI. It speaks NETCONF to stellerid; the
one exception is LLDP discovery of peer stelleri instances
(`show instances`), which queries the local lldpd directly. Unknown
input is an error; shrike never shells out to UNIX commands.

### Connecting

```sh
shrike                                      # UNIX socket, default path
shrike --socket /var/run/stelleri/netconf.sock
shrike -c "show interfaces"                 # run one command and exit
STELLERI_SCTP_DTLS=host.example:830 \
STELLERI_DTLS_CERT=client.pem \
STELLERI_DTLS_KEY=client-key.pem \
STELLERI_DTLS_CA=ca.pem \
STELLERI_USERNAME=paige shrike              # DTLS-over-SCTP
```

The client certificate must name the username it logs in as.
`STELLERI_PASSWORD` adds the PAM password when the daemon was started
with `--sctp-pam`. Plain SCTP does not exist and SSH endpoints will
never be implemented.

Find peer instances on the local network, and advertise this one:

```
> show instances
# shrike settings advertise lab1
```

### Modes

shrike has exec (`>`), enable (`#`) and configuration
(`(config)#`, `(config-if)#`, `(config-router)#`) modes. `enable`
enters privileged mode, `configure terminal` (or `configure`) enters
configuration mode, `exit` leaves a mode, `end` returns to privileged
mode.

There is one grammar, not per-vendor dialects: shrike borrows the
best spellings from Cisco IOS, Junos, VyOS and vtysh and invents its
own where none of them fit. The hierarchical mode forms
(`interface em0`, `shutdown`, `ip route ...`), the `set`/`delete`
path forms (`set interfaces interface em0 mtu 9000`) and the `show`
aliases (`show routes`, `show ip route`, `show route`,
`show running-config`, `show configuration`) all parse in the same
session and record the same candidate operations; nothing is hidden
behind a dialect selection.

`help` shows the commands available in the current mode.
Completion and history work in the interactive shell; `~/.shrikerc`
is executed at startup.

### Showing state

```
> show interfaces
> show interfaces em0
> show interfaces ethernet
> show interfaces wireless
> show interfaces loopback
> show interfaces vlan
> show interfaces bridge
> show interfaces lagg
> show interfaces tunnel
> show ip interface brief
> show routes
> show route instance red
> show neighbors
> show access-lists
> show lldp neighbors
> show wireless radios
> show wireless radio iwlwifi0
> show netgraph nodes
> show netgraph hooks
> show netgraph types
> show vnet
> show system
> show keystore
> show truststore
> show netconf-server
> show datastore candidate
> show datastore operational
> show running-config
> show candidate-config
```

`show interfaces <type>` prints a table with columns for that type:
ethernet (media, speed/duplex), wireless (parent radio, mode, SSID,
channel, signal), vlan (parent, tag), bridge and lagg (members),
tunnel (endpoints). `show keystore` and `show truststore` mask secret
material; cleartext keys are never printed.

### Configuration workflow

Configuration commands record candidate operations; nothing touches
the kernel until `commit`. Commit pre-validates every recorded
operation and sends them as one edit-config plus one commit, so a
failed commit applies nothing and the recorded operations are kept
for fixing and retrying. `rollback` discards the recorded candidate.

```
# configure terminal
(config)# interface em0
(config-if)# description uplink
(config-if)# ip address 192.0.2.10/24
(config-if)# enabled true
(config-if)# exit
(config)# commit check
(config)# commit
```

Confirmed commit, with automatic rollback unless confirmed:

```
(config)# commit confirmed 60
(config)# commit persist-id <persist-id>
# cancel-commit
```

The `set`/`delete` path forms record the same operations:

```
(config)# set interfaces interface em0 description uplink
(config)# set interfaces interface em0 mtu 9000
(config)# delete interfaces interface em0 mtu
(config)# commit
```

Datastore operations are also available directly: `lock <datastore>`,
`unlock <datastore>`, `validate <datastore>`,
`copy-config <source> <target>`, `delete-config startup`.

### Creating interfaces

`create interface <name> <clone-type> [param value]...` creates a
cloned interface with its parameters in one line. Clone types:
`vlan`, `bridge`, `lagg`, `lo`, `epair`, `tap`, `tun`, `gif`, `gre`,
`vxlan`, `geneve`, `wg`, `stf`, `ovpn`, `me`, `carp`, `disc`, `enc`,
`pflog`, `pfsync`, `faith`, `ppp`, `sppp`, `wlan`. Parameters are
the interface leaves (`mtu`, `media`, `enabled`, `network-instance`,
`tunnel-source`, `tunnel-destination`, `tunnel-network-instance`,
capabilities, media options, groups, bridge members, addresses,
neighbors, per-type container leaves); `description <text...>` goes
last.

```
(config)# create interface vlan10 vlan parent-interface igb0 vlan-id 10 address 192.0.2.1/24 description lab vlan
(config)# create interface bridge0 bridge member igb1 member epair0a
(config)# create interface lagg0 lagg lagg-protocol lacp member igb2 member igb3
(config)# create interface gif0 gif tunnel-source 192.0.2.10 tunnel-destination 198.51.100.1 tunnel-network-instance red
(config)# create interface lo1 lo address 127.0.0.2/32
(config)# delete interface vlan10
(config)# commit
```

`tunnel-network-instance` is the tunnelfib binding: the network
instance whose FIB the tunnel's outer traffic uses. Existing
interfaces take the same parameters in `(config-if)#` mode:
`description`, `enabled`, `mtu`, `media`, `capability`, `managed`,
`network-instance`, `shutdown`, `ip address`, `ipv6 address`,
`neighbor`.

### Wireless

FreeBSD WiFi adapters are parent radios; usable interfaces are wlan
VAPs cloned from a parent with a mode. Show the parents, then create
a VAP:

```
> show wireless radios
(config)# create wireless vap wlan0 parent iwlwifi0 mode station
(config)# wireless interface wlan0 network home-net security WPA2_PERSONAL
(config)# wireless interface wlan0 network home-net passphrase <passphrase>
(config)# wireless interface wlan0 network home-net enabled true
(config)# wireless radio iwlwifi0 country US
(config)# commit
> show interfaces wireless
# wireless scan wlan0
> show wireless scan
```

Modes: `station`, `adhoc`, `ibss`, `mesh`, `monitor`, `hostap`,
`wds`. Network security values include `OPEN`, `WPA2_PERSONAL`,
`WPA3_SAE`, `WPA3_2_SAE_TRANSITION`, `WPA2_ENTERPRISE`; enterprise
networks take `eap-method`, `identity` and `password` leaves.
WPS and DPP enrolment: `wireless wps-push-button wlan0`,
`wireless wps-pin wlan0`, `wireless dpp-bootstrap wlan0 <uri>`.
Passphrases can reference ietf-keystore symmetric keys instead of
cleartext (see Keystore).

### Network instances and routes

A network instance with `fib-root` is backed by a FreeBSD FIB;
interfaces bind to it with `network-instance`, and static routes
select it by name:

```
(config)# network-instance red fib 10
(config)# interface vlan10
(config-if)# network-instance red
(config-if)# exit
(config)# router static
(config-router)# route 198.51.100.0/24 192.0.2.1
(config-router)# exit
(config)# commit
> show routes
> show route instance red
```

`ip route <prefix> <nexthop>` and `ipv6 route <prefix> <nexthop>`
record the same static routes from `(config)#`. Special next hops
(`blackhole`, `unreachable`, `prohibit`) and per-route
`network-instance` are supported in the hierarchical form.

### Firewall (ACLs)

ACLs map to ipfw rule sets. stelleri owns the set named by
`ipfw-set`: it is flushed and rebuilt on every relevant commit. Do
not point it at a set containing rules managed by anything else, and
never point two ACLs at one set.

```
(config)# access-list wan-in ipfw-set 10
(config)# access-list wan-in permit 6 0.0.0.0/0 192.0.2.10/32
(config)# acl-attachment igb0 ingress wan-in
(config)# commit
> show access-lists
```

Ethernet matches (source/destination MAC, ethertype) use the
hierarchical form, and enable `net.link.ether.ipfw` while L2 rules
are present:

```
(config)# set firewall acl wan-in ace block-bad eth-source-mac aa:bb:cc:dd:ee:ff
(config)# set firewall acl wan-in ace block-bad ethertype 0x0806
```

### Netgraph

Netgraph state is YANG data in the datastore, reconciled by the
netgraph plugin through the kernel control socket on commit. shrike
only speaks NETCONF.

```
(config)# netgraph node bridge0 type bridge
(config)# netgraph node eiface0 type eiface
(config)# netgraph connection bridge0 link0 eiface0 ether
(config)# commit
> show netgraph nodes
> show netgraph hooks
> show netgraph node bridge0
```

Typed per-node parameters exist for common node types (ether, iface,
bridge, vlan, pppoe, socket, ksocket, one2many, bpf); deleting a
managed node shuts it down.

### VNET and epair

VNET support binds interfaces to existing vnet jails; jail lifecycle
is not stelleri's (that is sparverius territory, undecided). epair
pairs are created as `epair<N>a`/`epair<N>b` peers:

```
(config)# vnet epair epair0
(config)# vnet jail web interface epair0b
(config)# commit
> show vnet
> show epair
```

Deleting the binding reclaims the interface to the host; the jail
itself is not touched.

### Keystore and truststore

Keys and certificates live in ietf-keystore / ietf-truststore and
are referenced by wireless networks and DTLS endpoints instead of
ad-hoc file paths:

```
(config)# set keystore symmetric-key home-psk cleartext-key <base64>
(config)# set truststore certificate-bag ca certificate root cert-data <base64>
(config)# commit
> show keystore
> show truststore
```

Secret values are masked in candidate and show output and never
echoed.

### System

```
(config)# hostname threadripper
(config)# ntp server 192.0.2.123
(config)# ip name-server 192.0.2.53
(config)# commit
> show system
```

### Subscriptions

RFC 8639 subscriptions and RFC 8641 yang-push, from the shell:

```
# subscription establish datastore operational on-change subtree /ietf-interfaces:interfaces
# subscription establish stream NETCONF
> show subscriptions
> show notifications 5000
# subscription delete <id>
```

Kernel routes are operational data under
`/ietf-routing:routing/ribs/rib/routes`; subscribe to that subtree
with yang-push to observe route changes. There is no RFC 5277
`create-subscription`.

## YANG modules

Bundled under `yang/`: `ietf-interfaces`, `ietf-ip`, `ietf-routing`,
`ietf-ipv4-unicast-routing`, `ietf-ipv6-unicast-routing`,
`ietf-network-instance`, `ietf-access-control-list`, `ietf-packet-fields`,
`ietf-system` (RFC 7317), NETCONF/NMDA/datastore/yang-library modules,
`iana-if-type`, `iana-routing-types`, `iana-crypt-hash` (imported by
`ietf-system`), the OpenConfig LLDP model and its imports under
`openconfig/`, the modules required by libyang and libnetconf2,
the RFC 8639/8641 subscription modules
(`ietf-subscribed-notifications`, `ietf-yang-push`), and the local
modules, split by domain so each holds only the FreeBSD mechanism no
standard module models: `stelleri-if-type` (clone-driver interface type
identities), `stelleri-interfaces` (clone/media/capabilities),
`stelleri-routing` (network-instance binding, RIB FIB, route flags),
`stelleri-network-instance` (`fib-root`, `fib`), `stelleri-ipfw`
(`ipfw-set`/`firewall-set`, feature-gated NAT/dummynet actions),
`stelleri-sctp-server` (the DTLS-over-SCTP endpoint transport),
`stelleri-wireless` (parent radios, wlan VAPs, station networks),
`stelleri-netgraph` (nodes, hooks, connections) and `stelleri-vnet`
(vnet jail bindings, epair pairs), plus `ietf-keystore`/
`ietf-truststore`/`ietf-crypto-types` for keys and certificates. There is
no single `stelleri` module and no local notifications module. The daemon never reads
modules from the host: it disables libyang's default search paths and searches
only the bundled directories.

## System

`ietf-system` (RFC 7317) is implemented by `SystemPlugin` for hostname
(`sethostname(3)`), `clock/timezone-name` (the tzsetup(8) files:
`/etc/localtime` copied from `/usr/share/zoneinfo`, name recorded in
`/var/db/zoneinfo`), `dns-resolver` (atomic `resolv.conf` rewrite,
comments and unmodelled options preserved) and `ntp` server/peer/pool
lines (atomic `ntp.conf` rewrite, every other line preserved; a running
ntpd picks that up on its next restart, which is the service manager's
call). Operational data reports the actual hostname, installed timezone,
the resolver/NTP contents of those files, and `system-state`
platform (uname) and clock (`current-datetime`, `boot-datetime` from
`kern.boottime`). Removing a configured domain restores the baseline
captured before stelleri first managed it. `contact`/`location` have no
FreeBSD mechanism and are stored configuration only.

Not implemented, plainly: the `authentication`, `local-users`, `radius`
and `radius-authentication` features are not advertised, so those leaves
do not exist in the schema — stellerid does not manage the password
database or `authorized_keys` (PAM, the DTLS client certificate and NACM
remain the authentication story). `ntp-udp-port`/`dns-udp-tcp-port` are
not advertised (neither file has a per-server port).
`clock/timezone-utc-offset` and `ntp/enabled=false` are rejected at
commit: FreeBSD timezones are TZif zone files, and stelleri does not
manage the ntpd service. A symlinked `resolv.conf`/`ntp.conf`, or one
containing directives the model cannot represent without losing meaning,
is refused rather than rewritten. The `set-current-datetime` RPC sets
the clock (`clock_settime(2)`, refused with `ntp-active` while NTP is
configured, per RFC 7317); `system-restart`/`system-shutdown` are
refused because stellerid is not PID 1 and must not bypass shutdown
sequencing.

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
automatically. Effective values are reported back under `/lldp/state`, and discovered
neighbors under `/lldp/interfaces/interface/neighbors`.

In shrike, `show instances` discovers peer Stelleri instances over LLDP
(locally, through lldpd), independently of the NETCONF session. That
discovery is the one exception to the NETCONF-only client rule:
everything else the client does speaks NETCONF, and advertising this
instance (`shrike settings advertise`) is an LLDP configuration edit
over NETCONF.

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

libnetconf2 carries a local DTLS-over-SCTP transport
(`NC_TI_SCTP_DTLS`; plain SCTP does not exist): the daemon serves NETCONF on
its UNIX socket plus optional DTLS-over-SCTP listeners (`--sctp` with
`--dtls-cert/--dtls-key/--dtls-ca`). DTLS clients authenticate with
certificates that name their username, and optionally a PAM password.

SSH-never build coupling, explicitly: stellerid will never serve SSH or
plain-TLS endpoints, but the DTLS delta is compiled under libnetconf2's
`ENABLE_SSH_TLS` guard (session storage, OpenSSL backend, accept
dispatch, its CMake source list), so the build keeps
`ENABLE_SSH_TLS=ON` (PAM on, OpenSSL backend forced) as a build-time
coupling only. No SSH/TLS endpoint is ever configured, and
libssh/libcurl/OpenSSL/PAM remain runtime dependencies of the installed
binaries until the delta is upstreamed as a proper transport.

> **Warning:** before `git subtree pull`ing `3rdparty/libnetconf2`,
> preserve the local SCTP/DTLS delta. It is not upstream; a plain pull
> conflicts or silently drops the transport. The patch-series record,
> protocol description and pull checklist are in
> `docs/libnetconf2-sctp-delta.md`. Actual upstreaming (CESNET MR) has
> not been done.

Edits are built as libyang data trees everywhere (client, plugins,
notifications) and serialized by libyang only at protocol boundaries; no
code hand-assembles XML text.

## Testing

```sh
ctest --preset default
```

The shrike unit tests run under CTest with the rest; they can also be
run directly:

```sh
python3 -m unittest discover -s addons/shrike/tests
```

Privileged kernel tests (they add and remove a loopback address, a route and
an ipfw set) run only when explicitly enabled as root:

```sh
sudo STELLERI_PRIVILEGED_TESTS=1 ./build/tests/stelleri-privileged-tests
```

## Security notes

- By default the only listener is the local UNIX socket
  (`/var/run/stelleri/netconf.sock`, mode 0660); the connecting
  process's name is sent before the hello and mapped by libnetconf2's
  UNIX user mapping. With `--sctp` there **is** a network listener:
  DTLS-over-SCTP with mutual certificates (the client certificate must
  name the username it logs in as) and an optional PAM password. There
  is no SSH listener, ever, and no plain SCTP.
- NACM protocol-operation, data-node read/write and notification rules are
  enforced when NACM is configured. Members of the `wheel` group are
  permitted by a built-in default rule-list (explicit rules still win), so
  administrators cannot lock themselves out with the default-deny policy.
  Persisted datastores keep only explicitly set leaves, so implicit NACM
  defaults never turn into enforcing configuration on reload.
- The daemon needs root for kernel configuration; it currently does not drop
  privileges. lldpd runs with privilege separation (`_lldpd` user).
- The ipfw plugin flushes the configured set on every relevant commit.

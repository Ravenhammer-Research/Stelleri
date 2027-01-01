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
| System plugin (`ietf-system`: hostname, timezone, DNS resolver, NTP, GPS) via sethostname(3), tzsetup files, and the unbound/chronyd/gpsd control sockets; no daemon config files managed | implemented 2026-12-27, tests not run (see below) |
| Hardware plugin (`ietf-hardware`/`iana-hardware` inventory) via libdevinfo and hw.* sysctls | implemented 2026-12-27, tests not run |
| Wireless plugin (`stelleri-wireless`: parent radios, wlan VAPs incl. ahdemo/tdma, station/hostap networks, wlan long tail) via net80211 ioctls and the wpa_supplicant/hostapd control sockets (runtime SET, static bootstrap configs) | implemented 2026-12-27, tests not run; hostap not vendored as a subtree yet (see `docs/subtree-import.md`) |
| Netgraph plugin (`stelleri-netgraph`: nodes, hook connections, typed per-type parameters, PPP bypass-daemon session) via the netgraph control socket | implemented 2026-12-27, tests not run; the PPP bypass daemon itself is not in this repo |
| VNET plugin (`stelleri-vnet`: vnet jail bindings, interface loans, epair pairs, per-jail mounted vnet-root tree) via jail parameters, interface moves and a jail_attach worker | implemented 2026-12-27, tests not run |
| Jail/VM/ZFS plugins (`stelleri-jail`/`stelleri-vm`/`stelleri-zfs`) via the sparverius IPC (`docs/sparverius-ipc.md`) | stelleri side implemented 2026-12-27, tests not run; the sparverius (SPARVERIUS/2) side is specified, not implemented, so lifecycle commits fail plainly until it exists |
| Operational data | interfaces (incl. media/capability state), neighbors, ACL statistics, kernel routes under `ietf-routing` RIBs, LLDP neighbors, `ietf-system` platform/clock/hostname/timezone/DNS/NTP state, yang-library |
| NACM enforcement | protocol-operation, data-node and notification rules (wheel administers by default) |
| shrike CLI (modes, completion, one unified grammar with `set`/`delete` path forms, commit of interface settings, LLDP discovery and configuration, UNIX or DTLS/SCTP transport) | working |
| Schema-mount | `vrf-root` works in plugins; `vsi-root`/`vv-root` registered in core, not implemented end-to-end; schema-mount operational data is provisioned by the datastore (shared-schema, parent-reference, per-instance yang-library), no inline fallback |

See `TODO.md` for the full list.

## Architecture

```
3rdparty/        vendored dependencies (git subtrees)
addons/shrike/   shrike, the CLI shell (Python, own vendored dependencies)
addons/cpython/  CPython bindings for the stelleri client
yang/            IETF/IANA/OpenConfig/libyang/libnetconf2 models + the split
                 stelleri-* modules (if-type/interfaces/routing/
                 network-instance/ipfw, sctp-server, wireless,
                 netgraph, vnet, jail, vm, zfs, system)
src/core/        schema context, datastore, NACM, schema mount, yang-library
src/netconf/     NETCONF server built on libnetconf2; sessions and subscriptions
src/kernel/      no-exec kernel layer (ioctl, routing socket, ipfw socket,
                 neighbor socket, daemon control sockets, sparverius IPC)
src/plugins/     system, hardware, interfaces, routing, firewall, LLDP,
                 wireless, netgraph, vnet, jail, vm and zfs providers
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
| `ietf-network-instance:network-instance` + `stelleri-fib:fib` | FIB number; `SIOCSIFFIB` for interfaces bound to it |
| `ietf-routing` static routes | `PF_ROUTE` (`RTM_ADD`/`RTM_DELETE`) per FIB |
| `ietf-access-control-list` + `stelleri-ipfw:ipfw-set` | ipfw rule set via `IP_FW3` sockopts |
| `ietf-interfaces` neighbors (`ietf-ip` neighbor entries) | ARP/NDP via the routing socket |
| `openconfig-lldp` | vendored lldpd daemon via its control socket |
| `ietf-system` hostname / timezone / DNS / NTP / GPS | `sethostname(3)`; tzsetup files (`/etc/localtime`, `/var/db/zoneinfo`); unbound root forwarders, chronyd sources and the gpsd device pool over their control sockets (no `resolv.conf`/`ntp.conf`/daemon config files managed) |
| `ietf-hardware` components | libdevinfo device tree + hw.* sysctls (operational; alias/asset-id/uri stored config) |
| `stelleri-wireless` radios/VAPs/networks/long-tail | net80211 ioctls (clone params, radio config, long-tail parameters) + wpa_supplicant/hostapd control sockets (runtime `SET` from static bootstrap configs) |
| `stelleri-netgraph` nodes/connections/PPP session | netgraph control socket (`NGM_MKPEER`/`NGM_NAME`/`NGM_CONNECT`/`NGM_RMHOOK`/`NGM_SHUTDOWN`, per-type control messages); PPP session pushed to a bypass daemon over its UNIX socket (`STELLERI-PPP/1`) |
| `stelleri-vnet` jail bindings/epair pairs/vnet-root | jail parameter reads; interface loan/reclaim into a vnet jail; epair clone/destroy; mounted per-jail tree applied in a `jail_attach` worker |
| `stelleri-jail` / `stelleri-vm` / `stelleri-zfs` | sparverius IPC (`SPARVERIUS/2` ensure/remove/status); stellerid never calls `jail_set`, execs bhyve, or links libzfs |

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

The daemons stellerid configures over control sockets can also be
built from their subtrees, off by default (a system daemon works
meanwhile): `STELLERI_BUILD_WPA_SUPPLICANT` and `STELLERI_BUILD_HOSTAPD`
(`3rdparty/hostap`), `STELLERI_BUILD_CHRONY` (`3rdparty/chrony`),
`STELLERI_BUILD_UNBOUND` (`3rdparty/unbound`) and `STELLERI_BUILD_GPSD`
(`3rdparty/gpsd`). Each builds from its subtree only -- a missing or
incomplete subtree is a configure error, nothing is downloaded.
Build prerequisites beyond the above: bison for chrony, flex and
bison for unbound, scons and Python 3 for gpsd.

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

### Service units and daemon bootstraps

stellerid never execs the daemons it configures and never
generates their configuration files. The service manager
(sparverius) launches them from the units in `cmake/units/`
(installed to `STELLERI_UNITDIR`, default
`<sysconfdir>/sparverius/units`) and the static bootstrap
configs in `cmake/bootstrap/` (installed to
`<sysconfdir>/stelleri/`); stellerid then applies all desired
state over each daemon's control socket and reconciles on
commit and on its own startup. A restarted daemon therefore
comes up with no stelleri state until stellerid next applies.

| Daemon | Unit | Bootstrap | Runtime configuration |
| --- | --- | --- | --- |
| lldpd | `lldpd.service` | `lldpd-bootstrap.conf` (empty; `-O` so no unmanaged `lldpd.conf` is read) | lldpctl atoms over `/var/run/lldpd.socket` |
| chronyd | `chronyd.service` | `chrony-bootstrap.conf` (command socket, `cmdport 0`, no sources) | candm over `/var/run/chrony/chronyd.sock` |
| unbound | `unbound.service` | `unbound-bootstrap.conf` (listen + control socket on; unbound cannot bootstrap socket-only) | UBCT1 over `/var/run/unbound/unbound.ctl` |
| gpsd | `gpsd.service` | none (gpsd has no config file; unit arguments are the bootstrap) | `+device`/`-device`/`?devices` over `/var/run/gpsd.sock`, fixes from `127.0.0.1:2947` |
| wpa_supplicant | `wpa-supplicant.service` (per VAP, `wlan0` template) | `wpa-supplicant-bootstrap.conf` (`ctrl_interface` only, no networks) | `SET blob` + `ADD_NETWORK`/`SET_NETWORK`/`ENABLE_NETWORK`, `SET country` over `/var/run/wpa_supplicant/<vap>` |
| hostapd | `hostapd.service` (per hostap VAP, `wlan0` template) | `hostapd-bootstrap.conf` (`start_disabled=1`, bootstrap SSID never beacons) | `DISABLE` + `SET` each field + `ENABLE` over `/var/run/hostapd/<vap>`; `RELOAD` is never used (it would revert the runtime SETs) |

The wpa_supplicant/hostapd units are per-VAP templates: one
instance per wlan interface, interface name substituted by the
service manager/operator (multi-BSS is several hostap VAPs on
one parent radio, one hostapd each). Per-VAP unit generation by
stellerid/sparverius does not exist yet. EAP credentials reach
wpa_supplicant as named configuration blobs (`SET blob <name>
<hexdump>`, referenced as `blob://<name>`; there is no
`SET_BLOB` command). hostapd has no blobs, so resolved
EAP-server PEM from keystore/truststore is materialized as
0600 files under `/var/run/stelleri/` and named by the `SET`
fields — the one place wireless writes credential material; no
hostapd configuration file is written.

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
> show wireless
> show wireless radios
> show wireless radio iwlwifi0
> show wireless scan
> show wifi ap-scan
> show netgraph
> show netgraph nodes
> show netgraph hooks
> show netgraph types
> show vnet
> show epair
> show jails
> show vms
> show zfs
> show system
> show system-state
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
tunnel (endpoints). `show wireless` also prints the wlan long-tail
state leaves the driver reported. `show keystore` and
`show truststore` mask secret material; cleartext keys are never
printed.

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
> show wifi ap-scan wlan0
> show wireless scan
```

Modes: `station`, `adhoc`, `ibss`, `mesh`, `monitor`, `hostap`,
`wds`, `ahdemo`, `tdma` (tdma is an adhoc-demo VAP cloned with
`IEEE80211_CLONE_TDMA`). Network security values include `OPEN`,
`WPA2_PERSONAL`, `WPA3_SAE`, `WPA3_2_SAE_TRANSITION`,
`WPA2_ENTERPRISE`; enterprise networks take `eap-method`,
`identity` and `password` leaves. Hostap VAPs take one network
plus the hostap leaves, applied to a running hostapd with
`DISABLE` + `SET` + `ENABLE` from the static bootstrap config
(see Service units); multi-BSS is several hostap VAPs on one
parent radio. WPS and DPP enrolment:
`wireless wps-push-button wlan0`, `wireless wps-pin wlan0`,
`wireless dpp-bootstrap wlan0 <uri>`. Passphrases can reference
ietf-keystore symmetric keys instead of cleartext (see Keystore).

The wlan long tail — the ifconfig(8) cloned-wireless parameters
beyond the station/hostap model (ampdu/amsdu, HT/VHT, WME,
mesh/HWMP, TDMA slots, WEP, MAC ACL, desired channel, tx/roam
parameters, app-IEs) — is the `long-tail` container, applied
through net80211 ioctls after VAP creation and read back as
state:

```
(config)# wireless interface wlan0 long-tail ampdu-tx true
(config)# set interfaces interface wlan0 wireless long-tail desired-channel channel 36
(config)# set interfaces interface wlan0 wireless long-tail tx-params ieee11a unicast-rate 54.0
(config)# set interfaces interface wlan0 wireless long-tail chan-list 36
(config)# commit
> show wireless
```

Absent leaves leave the kernel setting alone, and removing a
leaf does not revert the kernel (most of these ioctls have no
unset), so a removed leaf leaves a stale kernel value until the
VAP is re-cloned or the value is set explicitly. WEP key
material and app-IE data are config-only and never reported in
state.

### Network instances and routes

A network instance is an ietf-network-instance entry with a
`vrf-root` (default) schema-mount point and a `stelleri-fib:fib`
number backing it with a FreeBSD FIB; interfaces bind to it with
`network-instance`, and static routes select it by name:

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

Rebuilding a set (or enabling `net.link.ether.ipfw`) on a
default-deny kernel would cut all traffic, SSH included, until
the new allow rules land. Commits therefore install a temporary
accept-all guard (rule 1, reserved set 31) before deleting or
rebuilding anything or flipping `net.link.ether.ipfw`, and remove
it last, restoring the configured policy. On a default-accept
kernel (`net.inet.ip.fw.default_to_accept=1`, a loader tunable
that must be set before the ipfw module loads -- loading ipfw
without it or without allow rules already in place drops the
session doing the loading) no guard is needed and none is
installed.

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
bridge, vlan, pppoe, ppp, pptpgre, l2tp, cisco, etf, hub, echo,
frame_relay, hole, atm state, socket, ksocket, one2many, bpf);
deleting a managed node shuts it down.

PPP negotiation is not stelleri's: ng_ppp forwards LCP/auth/IPCP/
IPV6CP/CCP control frames to a controlling daemon over its bypass
hook. The `ppp/session` leaves model that session (role, auth,
LCP/IPCP/IPV6CP/CCP and multilink bounds); on commit stelleri
pushes the full desired session to the daemon over its UNIX
control socket (`STELLERI-PPP/1` UPSERT/DELETE/STATUS, socket
path from `daemon-socket`), and the daemon owns the bypass hook,
the negotiation state machines and applying the negotiated
data-plane config. The bypass daemon itself is not in this
repository — a session commit with no daemon answering fails
plainly, never with a config-file fallback:

```
(config)# netgraph node ppp0 type ppp
(config)# netgraph node ppp0 ppp session daemon-socket /var/run/ppp.sock
(config)# netgraph node ppp0 ppp session role client
(config)# netgraph connection ppp0 bypass <daemon-node> bypass
(config)# commit
```

### Jails, VMs, ZFS and VNET

Jail, bhyve VM and ZFS pool/dataset/snapshot definitions are
YANG configuration (`stelleri-jail`, `stelleri-vm`,
`stelleri-zfs`); lifecycle is sparverius's, over the IPC in
`docs/sparverius-ipc.md` (`SPARVERIUS/2` ensure/remove/status).
stellerid never calls `jail_set`, execs bhyve, links libzfs or
runs `jail`/`bhyve`/`zpool`/`zfs` commands. The sparverius side
of SPARVERIUS/2 is specified but not implemented yet, so a
commit that needs lifecycle work fails plainly with its
`ERR unsupported` reply (or the absent-socket refusal) and
state reports `supervisor=unavailable`; nothing is emulated
locally. Removal only forgets unless the committed entry had
its destroy flag (`destroy-on-remove`) already true; jail roots
and VM disks are never deleted.

```
(config)# jail web path /jails/web vnet new
(config)# vm guest1 cpus 2 memory-mib 2048
(config)# zfs pool tank
(config)# commit
> show jails
> show vms
> show zfs
```

VNET binds interfaces to vnet jails (defined above or already
existing) and loans them in; epair pairs are created as
`epair<N>a`/`epair<N>b` peers. A jail's mounted `vnet-root`
tree is its own network configuration (interfaces, addresses,
static routes), applied inside the prison by a forked
`jail_attach` worker after the loan. Anything else in the
mounted tree — ACLs included — is rejected at commit naming
the node, rather than accepted and silently not applied to the
host stack.

```
(config)# vnet epair epair0
(config)# vnet jail web interface epair0b
(config)# commit
> show vnet
> show epair
```

Deleting the binding reclaims the interface to the host; the
jail itself is not touched by the binding.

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

`ietf-system` (RFC 7317) is implemented by `SystemPlugin` without
managing any daemon configuration file: hostname through
`sethostname(3)`, `clock/timezone-name` through the tzsetup(8)
files (`/etc/localtime` copied from `/usr/share/zoneinfo`, name
recorded in `/var/db/zoneinfo` — FreeBSD has no timezone daemon,
those files are the mechanism), `dns-resolver` server addresses
as unbound's root forward zone over its control socket, `ntp`
servers/peers/pools on chronyd over its Unix command socket, and
GPS devices (`stelleri-system:gps`) in gpsd's pool over its
control socket, reconciled desired-vs-pool (`?devices` list,
`+device`/`-device`, ACK/ERROR replies; a restarted gpsd gets
the configured pool re-added). The daemons start from the static
bootstrap configs and units above; removing a domain reconciles
its daemon back to empty. Operational data reports the actual
hostname, installed timezone, the forwarders/sources read back
from unbound/chronyd, the current GPS fix, and `system-state`
platform (uname) and clock (`current-datetime`, `boot-datetime`
from `kern.boottime`). `contact`/`location` have no FreeBSD
mechanism and are stored configuration only.

Not implemented, plainly: the `authentication`, `local-users`,
`radius` and `radius-authentication` features are not
advertised, so those leaves do not exist in the schema —
stellerid does not manage the password database or
`authorized_keys` (PAM, the DTLS client certificate and NACM
remain the authentication story). `ntp-udp-port`/
`dns-udp-tcp-port` are not advertised. `clock/timezone-utc-offset`
is rejected at commit (FreeBSD timezones are TZif zone files);
`ntp/enabled=false` reconciles chronyd to no sources.
dns-resolver `search`/`timeout`/`attempts` are stub-resolver
(`resolv.conf`) options with no unbound equivalent and are
rejected at commit rather than written to `resolv.conf` or
dropped; a static base-system `resolv.conf` naming `127.0.0.1`
is assumed. The `set-current-datetime` RPC sets the clock
(`clock_settime(2)`, refused with `ntp-active` while NTP is
configured, per RFC 7317). `system-restart`/`system-shutdown`
are requested from sparverius over its IPC socket
(`docs/sparverius-ipc.md`, `--sparverius-socket` /
`--no-sparverius-socket`) and refused plainly when no socket is
configured or present — stellerid is not PID 1 and never calls
`reboot(2)` itself. The sparverius side of that protocol is
specified, not implemented yet.

There is no DHCP client or server, no router-advertisement
daemon, and no Kea/rtadvd/BIND integration in stelleri; that is
removed from scope, not a gap awaiting a daemon. DNS is unbound
forwarding only, as above.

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
| `3rdparty/libyang` | CESNET/libyang | v6.5.2 |
| `3rdparty/libnetconf2` | CESNET/libnetconf2 | v4.8.2 |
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

Four configured daemons are **not** vendored yet — hostap 2.11,
chrony 4.9, unbound 1.26.3, gpsd 3.28. The blocker is exact:
the work was done without git transport (the snapshot was not a
git checkout), and a GitLab Commits-API import would produce no
subtree merge metadata, so `git subtree pull` could not update
it. `docs/subtree-import.sh` performs the four squashed subtree
imports in a real checkout; see `docs/subtree-import.md`.
Until then their `cmake/*.cmake` files build the pinned,
hash-verified release tarballs when the `STELLERI_BUILD_*`
option is on, and switch to the subtree automatically once a
complete `3rdparty/<daemon>` exists.

Note: libnetconf2-cpp upstream binds only the NETCONF client. The server in
`src/netconf/` is our own RAII wrapper over libnetconf2's C server API.

libnetconf2 carries a local DTLS-over-SCTP transport
(`NC_TI_SCTP_DTLS`; plain SCTP does not exist): the daemon serves NETCONF on
its UNIX socket plus optional DTLS-over-SCTP listeners (`--sctp` with
`--dtls-cert/--dtls-key/--dtls-ca`). DTLS clients authenticate with
certificates that name their username, and optionally a PAM password.

SSH-never, explicitly: stellerid will never serve SSH or plain-TLS
endpoints. libnetconf2 v4.8.2 split the old `ENABLE_SSH_TLS` into
`ENABLE_SSH`/`ENABLE_TLS`, and the DTLS delta is compiled under the TLS
guard (`NC_TLS`: session storage, OpenSSL backend, accept dispatch, its
CMake source list), so the build sets `ENABLE_SSH=OFF` (no libssh
dependency) and `ENABLE_TLS=ON` (PAM on, OpenSSL backend forced) as a
build-time coupling only. No SSH/TLS endpoint is ever configured, and
libcurl/OpenSSL/PAM remain runtime dependencies of the installed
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

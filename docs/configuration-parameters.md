# Configuration parameters

Stelleri is a software defined networking platform built by Ravenhammer
Research Inc.

This page records configuration parameters verified live through the
shrike CLI against stellerid on a FreeBSD 16.0-CURRENT VM on
2026-12-31, plus parameters that failed or could not be tested on
that VM, with the reason. "Verified" means: set through shrike
`configure`, `commit` completed, the value read back in
`show running-config` (and operational output where noted), then
deleted and committed again. The schema enumeration at that date
reported 1,449 nodes and 524 config leaves/leaf-lists; this page
covers a representative, safely-testable subset per area, not every
leaf. Parameters not listed are not claimed verified.

## Persistence

Committed configuration persists in `<data-dir>/startup.json`
(default data dir `/var/lib/stelleri`), written on commit in explicit
with-defaults mode and loaded/reconciled at daemon start
(`Datastore::loadStartup()`). Verified 2026-12-31:

- Commit, then daemon restart with the same data dir: configuration
  present and applied.
- VM reboot: `startup.json` intact, configuration present and
  applied after manually restarting stellerid. stellerid does not
  auto-start on that VM yet (no sparverius/init integration there);
  a stale socket file remained after reboot.
- Uncommitted candidate changes do not persist: they are local to
  the shrike session and vanish on exit.
- Delete + commit persists: the deleted item stays deleted across
  daemon restart, and is gone from `startup.json`.
- Confirmed commit (`commit confirmed 15 persist <id>`) applies to
  running, leaves startup unchanged, and rolls back on timeout.

## Verified parameters

### Interfaces

| Parameter | Example | Notes |
| --- | --- | --- |
| description | `set interfaces interface lo0 description persist-test-1` | persisted across restart/reboot |
| enabled | `set interfaces interface lo0 enabled true` | set/delete verified |
| mtu | `set interfaces interface lo0 mtu 16384` | delete fixed 2026-12-31 (placeholder below range) |
| address | `set interfaces interface lo0 address 127.0.0.2/32` | appeared in `show routes` as direct; delete verified |

### Network instances / FIB

| Parameter | Example | Notes |
| --- | --- | --- |
| stelleri-fib:fib | `set network-instances network-instance persisttest stelleri-fib:fib 7` | persisted across restart/reboot |
| enabled | `set network-instances network-instance persisttest enabled true` | set/delete verified |

### Routing

| Parameter | Example | Notes |
| --- | --- | --- |
| static discard route | `set routing-options static route 198.51.100.0/24 discard` | blackhole in `show routes`; delete verified |
| multipath | `set routing multipath true` | set/delete verified |

### System

| Parameter | Example | Notes |
| --- | --- | --- |
| contact | `set system contact persist@example.invalid` | persisted |
| location | `set system location persist-lab` | delete persistence verified |
| host-name | `set system host-name persist-host` | delete fixed 2026-12-31 (empty baseline hostname cannot be unset via sethostname; OS name stays until changed) |
| time-zone | `set system time-zone UTC` | set/delete verified |

### Firewall (unattached; nothing that can cut management)

| Parameter | Example | Notes |
| --- | --- | --- |
| ACL type | `set firewall acl persisttest type ipv4-acl-type` | delete verified |
| ACL ipfw-set | `set firewall acl persisttest ipfw-set 20` | delete verified |
| dummynet pipe bandwidth | `set firewall dummynet pipe 99 bandwidth 1000000` | delete verified |

### NACM

| Parameter | Example | Notes |
| --- | --- | --- |
| enable-nacm | `set nacm enable-nacm true` | persisted in startup.json; not shown by `show running-config` |
| read-default | `set nacm read-default permit` | persisted in startup.json |

Warning, verified the hard way: the ietf-netconf-acm container
carries a default-deny-write annotation that the wheel bypass does
not override. Enabling NACM without first creating an explicit
permit rule for the NACM subtree locks out further NACM writes
(`NACM denies write access to /ietf-netconf-acm:nacm`), including
deleting the leaves just set. Create the group/rule-list permit
before or in the same commit as enabling NACM. Recovery from the
lockout is editing `startup.json` with the daemon stopped.

## Failed / not standalone

- `set netconf-server idle-timeout 3600`: the listen presence
  container requires at least one endpoint (`min-elements 1`), so
  idle-timeout alone fails server validation (`LY_EVALID`).
  Configuring an endpoint to satisfy it can replace the bootstrap
  endpoints, so it was not forced on the management socket. A
  client bug was fixed on the way: the client preload was missing
  the `tls-listen` feature, so the node could not even be built
  client-side.
- LLDP (`set protocols lldp system-name/hello-timer/ttl`): commit
  fails when lldpd is not running ("Unable to connect to lldpd
  daemon"); no lldpd binary/daemon was present on the test VM.
  Not verified.
- DNS name-server (`set system name-server 192.0.2.53`): commit
  fails when unbound is not running (control socket absent).
  Not verified on that VM.
- NTP server (`set system ntp server 192.0.2.10 prefer true`):
  commit fails when chronyd is not running (command socket absent).
  A shrike bug was fixed on the way: the prefer/iburst form did not
  record the mandatory udp/address leaf, so a fresh entry failed
  validation before reaching the plugin. Not verified end-to-end
  on that VM.

## Not tested on the VM (no claim)

- Wireless: no radio on the VM.
- Jail/VM/ZFS lifecycle: sparverius IPC listener not implemented;
  lifecycle commits fail supervisor-unavailable by design.
- Netgraph, VNET/epair assignment, SCTP/DTLS endpoints, keystore/
  truststore secret material: not exercised in this pass (secret
  material is never put in transcripts).
- Anything that could break SSH/management (management interface
  address/FIB changes, ipfw deny rules, ACL attachment): deliberately
  not tested.

## Authentication: UNIX peer credentials and PAM

UNIX-socket identity is peer-derived, not client-asserted.
libnetconf2 obtains the peer uid from the socket
(`unsock_get_uid`), reads the requested username the client sends
before the hello, and disconnects the client if the requested name
is not the peer uid's passwd name. stellerid configures no unix
user-mapping, so this holds for every user including root (a
previous `"*"` mapping for the daemon user let a root client assert
any name; removed 2026-12-31). The NACM subject is
built from that username and its system groups
(`Nacm::subjectForUser`, getgrouplist).

With `--unix-pam SERVICE` (e.g. `stelleri-netconf`, installed from
`etc/pam.d/stelleri-netconf`), stellerid additionally requires the
peer user to pass `pam_acct_mgmt()` for that service at accept
time: account validity only, no password prompt, because the user
is already logged in and peer credentials proved who they are.
Without `--unix-pam`, peer-credential identity alone is used. A
`--unix-pam` service with no `/etc/pam.d/<service>` file fails
closed (OpenPAM would otherwise fall back to the permissive
"other" service).

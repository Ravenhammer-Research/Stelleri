# Architecture

Sparverius is a FreeBSD service manager. This document describes how the pieces
fit together and how the project maps systemd concepts onto FreeBSD.

## Components

```
            sparvctl (CLI)          third-party tools
                   \                    /
                    \   libsparv      /
                     \    IPC        /
                      v              v
                 +----------------------+
                 |        sparvd        |
                 |  event loop + unit   |
                 |  supervisor + jail/  |
                 |  VM managers (later) |
                 +----------------------+
                      |        |
              services|        |jails (M3), bhyve VMs (M4)
                      v        v
                 process groups, jail(8), bhyve(8)
```

- `libsparv` contains the unit model, configuration parser, dependency graph,
  control protocol, process spawning, platform helpers and the Raven journal
  format.
- `sparvd` owns runtime state and is the only component that talks to the
  kernel on behalf of units.
- `sparvctl` is a thin client over `libsparv`.
- `ravend` collects log messages into Raven journal files and answers queries;
  `raven` is its client. See [RAVEN.md](RAVEN.md).
- `sparv-init` is the PID 1 entry point: early boot preparation, then
  `execvp` of `sparvd --pid1`.

## Event loop

`sparvd` is single-threaded. One `kqueue` instance drives everything:

| Filter | Ident | Purpose |
| --- | --- | --- |
| `EVFILT_READ` | control socket | accept clients |
| `EVFILT_READ` | client socket | read requests |
| `EVFILT_WRITE` | client socket | flush queued responses |
| `EVFILT_READ` | devd socket | device events for `.device` units |
| `EVFILT_SIGNAL` | `SIGCHLD` | reap children |
| `EVFILT_SIGNAL` | `SIGTERM`, `SIGINT` | graceful shutdown |
| `EVFILT_TIMER` | timer id | 100 ms tick: timeouts, restart backoff, shutdown deadline |

Signals are set to `SIG_IGN` so the default action does not terminate the
process while `kqueue` reports them. Signal dispositions survive `execve`, so
`spawn()` resets `SIGTERM`, `SIGINT` and `SIGPIPE` to `SIG_DFL` in the child
before exec. This was a real bug in early development: services inherited the
daemon's `SIGTERM` ignore and could not be stopped.

Client sockets are non-blocking. Each connection has an input buffer and an
output buffer; requests are processed synchronously and responses are queued.
A slow client cannot block the daemon.

## Supervision

`libsparv`'s `spawn()` does a `fork` + `execve`:

- the executable is resolved in the parent against `PATH`
- user/group are resolved with `getpwnam_r`/`getgrnam_r` in the parent
- a close-on-exec error pipe reports `exec` failures synchronously to the parent
- the child calls `setsid()` (a new session and process group, so it does not
  inherit the daemon's controlling terminal), optionally
  `initgroups`/`setgid`/`setuid`, applies `chdir`, redirects stdio, then closes
  every descriptor above stdio except the error pipe (`close_range(2)`) and
  execs

Runtime state per unit:

```
inactive -> activating -> active -> deactivating -> inactive
                |            |            |
                +------------+------------+----> failed
```

- `simple` services become `active` as soon as exec succeeds.
- `oneshot` services stay `activating` until the process exits; success leads
  to `inactive` (or `active` with `RemainAfterExit=yes`).
- `forking` services stay `activating` until the launcher exits successfully;
  the daemon pid is then read from `PIDFile` and watched with
  `EVFILT_PROC` (`NOTE_EXIT`), or polled if kqueue cannot watch it. Forking
  requires `PIDFile=`.
- `notify` services stay `activating` until they send `READY=1` to
  `$NOTIFY_SOCKET` (sd_notify compatible). Each notify unit gets its own
  datagram socket under `<runtime>/notify/`, chowned to the service user and
  mode 0600, so a message cannot be attributed to the wrong unit.
- `ExecStop`, when configured, runs first and the service is signalled after it
  exits; the stop timeout covers both phases.
- on unexpected exit, `Restart=on-failure|always` schedules a restart with
  exponential backoff (`RestartSec` shifted by attempt count, capped at 30 s).
  The attempt counter resets after 10 s of stable running.
- `TimeoutStartSec` and `TimeoutStopSec` are enforced by the tick:
  `SIGTERM` first, then `SIGKILL`.
- shutdown stops every unit, waits up to 5 s, then `SIGKILL`s survivors.

When `sparvd` is not PID 1, `procctl(P_PID, getpid(), PROC_REAP_ACQUIRE, NULL)`
makes it the subreaper, so grandchildren of services are reparented to
`sparvd` and reaped instead of accumulating as zombies.

## Socket activation

A `.socket` unit owns one or more listening sockets (`ListenStream`,
`ListenDatagram`; unix paths or `address:port`) registered with kqueue
(`EVFILT_READ | EV_CLEAR`). When a connection arrives and the associated
service is not running, the daemon starts it. The listening descriptors are
duplicated into the child at fd 3..3+N and advertised with `LISTEN_FDS` /
`LISTEN_PID` (the `sd_listen_fds` protocol). `LISTEN_PID` can only be filled in
after `fork`, so the child rewrites the entry in place before `execve`; the
environment array passed to `execve` is built explicitly, which is why a plain
`setenv` in the child would not work.

The socket unit stays active when the service exits, so the next connection
reactivates the service. `Service=` overrides the default same-basename
association.

## Timers

`.timer` units are armed in the tick loop with monotonic deadlines.
`OnBootSec` is relative to daemon start, `OnActiveSec` to the timer unit's
start, and `OnUnitActiveSec` is approximated as a recurring interval from the
last elapse. When a deadline passes, the timer starts the same-named service
(or `Unit=`). Timers keep running while the service is active; the start is
skipped if the service is already active, activating or deactivating.

## Enablement

`enable`/`disable` (through `sparvctl` or the `enable-unit`/`disable-unit`
control methods) create or remove `<target>.wants/<unit>` and
`<target>.requires/<unit>` symlinks in the unit directory. The loader folds
those directories into the target's dependencies and synthesizes the target
when only the directory exists. A reload applies the change to inactive units;
active units keep the configuration they were started with.

## Unit model and transactions

Units are INI files; drop-ins override or extend the main file. List-valued keys
append, and an empty assignment resets them.

A start request runs a transaction:

1. Compute the closure over `Requires` and `Wants`.
2. Record the `Requires`-only closure: failures there abort the transaction.
3. Add ordering edges: `Requires`/`Wants`/`After` mean dependency before unit,
   `Before` is the inverse.
4. Topologically sort with lexicographic tie-breaking for reproducibility.
5. Start units in order. A failed `Wants` unit is logged and skipped; a failed
   required unit (or the root) aborts with an error.

`stop` computes the same plan and reverses it. Stop is asynchronous: processes
are signalled in order but the daemon does not wait for each one before
continuing to the next, so strict reverse ordering of termination is not
guaranteed yet.

### Network targets

Sparverius never configures network state itself; it supervises whoever
does (stellerid by default, see stelleri `etc/stellerid.service` (canonical; no duplicate in sparverius)). Two
sync-point targets decouple the provider from consumers:

- `network.target`: the network stack is configured. `stellerid.service`
  orders `Before=network.target`.
- `network-online.target`: the network stack's owner is up. A wait-online
  unit (stelleri `etc/stellerid-wait-online.service`,
  `Before=network-online.target`) holds the target until stellerid is
  serving NETCONF; Sparverius does not inspect interfaces, addresses or
  routes — that is entirely the provider's responsibility.

The boot target does not pull `network-online.target`; only units that
need connectivity declare `Wants=` + `After=network-online.target`.
Swapping the provider means swapping the units behind these targets.

## Control protocol

A compact binary protocol over a unix stream socket. There is no JSON, no
D-Bus, and no text parsing on the hot path. See [PROTOCOL.md](PROTOCOL.md).

Requests are handled by `Manager::dispatch`. Read-only methods (`ping`,
`version`, `list-units`, `get-unit`, `validate`) are available to any connected
user; control methods (`start-unit`, `stop-unit`, `restart-unit`, `reload`,
`shutdown`) require the daemon's own uid or root, checked via `getpeereid(3)`.

## Mapping systemd concepts to FreeBSD

| systemd | Sparverius / FreeBSD |
| --- | --- |
| cgroups | jails, `rctl`/`racct`, `cpuset`, `setrlimit`, `rtprio` |
| udev | `devd` |
| journald | Raven: `ravend` stores records, `raven` queries them |
| D-Bus | own binary protocol over unix socket |
| logind | out of scope (utmpx/devd if ever needed) |
| tmpfiles | helper unit type (M7) |
| systemctl | `sparvctl` |
| generators | jail.conf / fstab / ZFS generators (M5+) |
| socket activation | pass listening FDs with `SCM_RIGHTS` (M2) |
| `sd_notify` | native notify protocol, plus `sd_notify` compatibility (M2) |

## Jails

- `*.jail` units build a `JailSpec` from the raw `[Jail]` section. Keys are
  libjail parameter names (`host.hostname`, `allow.*`, `mount.fstab`, ...);
  `path` is required and `persist` defaults to 1 so a jail without processes
  stays alive.
- The manager creates the jail with `jailparam_set(..., JAIL_CREATE)` and keeps
  the jid. An existing jail with the same name is adopted, so persisted jails
  survive a daemon restart.
- Services can declare `Jail=www.jail`. The loader adds an implicit
  `Requires=`/`After=` on the jail unit, and the spawned child calls
  `jail_attach(jid)` before `chdir`/exec (so paths and `ExecStart` resolve
  inside the jail's filesystem view).
- Stopping a jail first stops its jailed services, then calls `jail_remove`,
  which kills any remaining processes.
- `exec.*` jail commands are not supported yet; use a service with `Jail=`.
- Creating jails requires root. The integration test runs only as root and is
  registered with `SKIP_RETURN_CODE 77`.

Still planned: `/etc/jail.conf` import, `rctl` limits, per-jail `sparvd`
instances.

## bhyve VMs

- `*.vm` units build a `VmSpec` from `[VM]`: `Name`, `Memory`, `VCPUs`, `Disk`,
  `Firmware` (UEFI bootrom), `Console` (nmdm), `BhyvePath`, `BhyvectlPath`.
- `bhyve_argv` generates a minimal command line: hostbridge, LPC, virtio-blk,
  com1, bootrom and the VM name. The bhyve process is supervised like a
  service (own process group, SIGTERM then SIGKILL on timeout).
- When bhyve exits, the manager runs `bhyvectl --destroy --vm=<name>` as a
  tracked stop command before considering the unit inactive.
- VM units are tested with fake `bhyve`/`bhyvectl` scripts: a real guest boot
  needs a guest image and hardware virtualization, which the test environment
  does not provide. `bhyveload` and `vm-bhyve` import are still to come.
- `bhyve` inside a jail needs verification on the target release before it is
  offered.

## Device units

- `.device` units are passive units driven by `devd(8)`. `sparvd` connects to
  devd's seqpacket socket (`--devd-socket`, default
  `/var/run/devd.seqpacket.pipe`) and parses system events (`!key=value ...`).
- Every `[Device] Match=` pattern must match an event (`fnmatch(3)` globs). The
  pseudo-field `event` is `attach` or `detach`; `type=DESTROY` is a detach.
- On attach the unit becomes active and the `Wants=` closure is started, so a
  service is triggered by enabling it into the device
  (`WantedBy=da0.device`). On detach the unit becomes inactive;
  `StopOnDetach=yes` also stops the wanted units.
- Without devd the units stay inactive and `sparvd` reconnects every 5 s. devd
  does not replay events, so a device that is already present when the daemon
  starts is only noticed on its next event.

## ZFS dataset units

- `.zfs` units manage one dataset through the base `libzfs(3)` (the kernel
  ioctl interface; there is no shelling out to `zfs(8)`). The base headers are
  OpenZFS headers missing a few companions, which `compat/include/` vendors
  from `/usr/src`.
- `[Dataset]` keys: `Dataset` (required), `Create` and `Mount` (default yes).
- Start is idempotent: the dataset is created only when missing and mounted
  only when it is not already mounted. Stop unmounts it; a busy dataset leaves
  the unit failed.
- The calls are synchronous like jail units (a handful of ioctls), so the
  unit is `active` as soon as the dataset is mounted.
- Dataset names are validated, and a clear error is reported if `/dev/zfs`
  is not available.

## Init mode

`sparv-init` is the PID 1 entry point:

- early boot: remount root read-write (`mount -uw /`, which `rc(8)` normally
  does), `fsck -p`, then `mount -a` (skipped in a jail or with `--skip-mount`);
  a failed step drops into a single-user shell (`--single`/`-s` forces it; the
  kernel passes `-s` for `boot -s`)
- then `execvp`s `sparvd --pid1`
- the kernel execs init with an empty environment and cannot pass arguments:
  `execvp` falls back to `_CS_PATH` (`/bin:/usr/bin`) and a boot target must be
  supplied by a wrapper or a default in the unit set
- `sparvd --pid1` does not set up the subreaper (PID 1 already is the reaper).
  As PID 1 it also relinquishes the console as controlling terminal
  (`TIOCNOTTY`), otherwise a console getty cannot claim it (`TIOCSCTTY` returns
  `EPERM`). The control methods `shutdown`, `poweroff` and `reboot` set a power action;
  after all units stop, PID 1 runs `umount -a -f`, `sync` and `reboot(2)`.
  PID 1 never exits: if `reboot(2)` fails it falls back to an emergency shell,
  because the kernel panics when init dies.
- inside a jail, PID 1 mode simply exits after shutdown, which ends the jail.

Testing limitation: FreeBSD jails do not remap pids, so the jail integration
test runs `sparv-init --pid1` (forced) rather than a real PID 1. Real PID-1
signal semantics and a real boot were verified on a bhyve VM (`sparvd` as
PID 1, unit supervision, console getty, `reboot` via `reboot(8)` signals).

## Privilege and sandboxing

- `sparvd` runs as root on a real system; the control socket is mode 0660.
- Peer credentials are checked on every request.
- Services can drop to a configured user/group before exec, run in a jail
  (`Jail=`), or be confined with `ChrootDirectory=` (requires root).
- `LimitNOFILE=` applies an RLIMIT_NOFILE limit in the child.
- Capsicum is not applied yet. Entering capability mode before `execve` does not
  work (path-based exec is forbidden in capability mode), so real Capsicum
  support requires privilege separation inside the daemon: a sandboxed worker
  would parse the control protocol while the supervisor keeps the privileged
  descriptors.
- A per-service jail sandbox (nullfs mounts, network namespace) is a later
  option modelled on systemd's sandboxing directives.

## Logging

Two stores coexist:

- each service's stdout/stderr is redirected to
  `/var/log/sparverius/<unit>.log` (mode 0640), rotated by `newsyslog`
  (`contrib/newsyslog.conf.d/sparverius.conf`); `sparvctl logs UNIT` reads it
- Raven: `ravend` collects kernel messages (`/dev/klog`), syslog datagrams
  (`/var/run/log`) and native senders into append-only journal files under
  `/var/log/raven`, rotated and vacuumed by size, and forwards classic syslog
  over UDP when configured; `raven` queries it over the control protocol.
  See [RAVEN.md](RAVEN.md) for the record format.

## C++ and toolchain

- C++26, compiled with base clang 21 on FreeBSD 16.
- `std::expected` for fallible operations (no exceptions for operational
  errors), `std::format`, ranges, `std::span`.
- `import std;` is not used yet: the base toolchain does not provide a prebuilt
  `std` module. Modules can be enabled later without changing the design.
- Reflection and contracts will be adopted when the toolchain supports them;
  nothing depends on them today.
- Plain-assert unit tests (`CHECK_*`/`REQUIRE_*` in `tests/unit/check.hpp`)
  run by CTest, one executable per test file; the integration test is a POSIX
  shell script that drives a real `sparvd` through `sparvctl`.

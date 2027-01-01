# Sparverius

Sparverius is a service manager for FreeBSD in the spirit of systemd, built on
FreeBSD primitives instead of Linux ones. It supervises services today, and is
designed to manage jails and bhyve virtual machines from the same unit model.

Named after the American kestrel, *Falco sparverius*.

| Component | Purpose |
| --- | --- |
| `sparvd` | The daemon: supervisor, event loop, control server |
| `sparvctl` | Command line client |
| `sparv-init` | PID 1 entry point: early boot, then execs `sparvd --pid1` |
| `ravend` | Log collector and journal daemon (Raven) |
| `logctl` | Raven query client |
| `libsparv` | C++ library shared by all of them, usable by other control clients |

## Component dependency graph

Class hierarchy of the components and their dependencies. Composition
(`*--`) is ownership, dashed arrows (`..>`) are dependencies; executables
are marked `<<executable>>` and all link the single `sparv` library target.

```mermaid
classDiagram
    direction TD

    namespace executables {
        class sparv_init["sparv-init"] {
            <<executable>>
            PID 1 entry point
        }
        class sparvd {
            <<executable>>
            supervisor daemon
        }
        class sparvctl {
            <<executable>>
            control CLI
        }
        class ravend {
            <<executable>>
            Raven log daemon
        }
        class logctl {
            <<executable>>
            Raven query CLI
        }
    }

    namespace sparv_daemon["sparv::daemon (src/sparvd)"] {
        class Manager {
            +initialize() VoidResult
            +run() VoidResult
        }
        class RuntimeUnit {
            +Unit unit
            +UnitState state
            +pid_t pid
        }
        class DaemonOptions["daemon::Options"]
        class UnitState {
            <<enumeration>>
            inactive
            activating
            active
            deactivating
            failed
        }
    }

    namespace sparv_ravend["sparv::ravend (src/ravend)"] {
        class Daemon {
            Raven daemon
        }
        class RavendOptions["ravend::Options"]
    }

    namespace libsparv["libsparv (include/sparv)"] {
        class Unit {
            +string name
            +UnitKind kind
        }
        class ServiceConfig
        class SocketConfig
        class TimerConfig
        class DeviceConfig
        class DatasetConfig
        class InstallConfig
        class UnitKind {
            <<enumeration>>
            service
            jail
            vm
            socket
            timer
            target
            device
            zfs
        }
        class UnitSet["config::UnitSet"]
        class LoadedUnit["config::LoadedUnit"]
        class StartPlan["graph::StartPlan"]
        class JailSpec["jail::JailSpec"]
        class VmSpec["vm::VmSpec"]
        class DatasetSpec["zfs::DatasetSpec"]
        class DevdEvent["device::DevdEvent"]
        class SpawnOptions["process::SpawnOptions"]
        class Identity["process::Identity"]
        class Logger["log::Logger"]
        class Error["error::Error"]
        class Value["value::Value"]
    }

    namespace sparv_ipc["sparv::ipc"] {
        class Client["ipc::Client"]
        class Request["ipc::Request"]
        class Response["ipc::Response"]
    }

    namespace sparv_raven["sparv::raven"] {
        class Entry["raven::Entry"]
        class FileHeader["raven::FileHeader"]
        class FileWriter["raven::FileWriter"]
        class FileContents["raven::FileContents"]
        class Filter["raven::Filter"]
        class ParsedMessage["raven::ParsedMessage"]
    }

    namespace external["External (FreeBSD)"] {
        class libjail
        class libzfs["libzfs + compat headers"]
    }

    sparv_init ..> sparvd : execvp sparvd --pid1
    sparvd *-- Manager
    ravend *-- Daemon
    sparvctl ..> Client : unix control socket
    logctl ..> Client : unix control socket

    Manager *-- "many" RuntimeUnit
    Manager *-- DaemonOptions
    Manager *-- Logger
    Manager ..> UnitSet : config load
    Manager ..> StartPlan : graph ordering
    Manager ..> Request
    Manager ..> Response
    Manager ..> Value
    Manager ..> DevdEvent
    RuntimeUnit *-- Unit
    RuntimeUnit ..> UnitState

    Daemon *-- RavendOptions
    Daemon *-- Logger
    Daemon ..> FileWriter
    Daemon ..> Entry
    Daemon ..> Filter
    Daemon ..> Value

    Unit *-- ServiceConfig
    Unit *-- SocketConfig
    Unit *-- TimerConfig
    Unit *-- DeviceConfig
    Unit *-- DatasetConfig
    Unit *-- InstallConfig
    Unit ..> UnitKind
    UnitSet *-- "many" LoadedUnit
    LoadedUnit *-- Unit
    StartPlan ..> UnitSet
    JailSpec ..> Unit
    VmSpec ..> Unit
    DatasetSpec ..> Unit

    Client ..> Request
    Client ..> Response
    Request ..> Value
    Response ..> Value

    FileWriter ..> Entry
    FileWriter ..> FileHeader
    FileContents *-- "many" Entry
    Filter ..> Entry
    ParsedMessage ..> Entry

    Manager ..> SpawnOptions
    Manager ..> Identity
    Manager ..> JailSpec
    Manager ..> VmSpec
    Manager ..> DatasetSpec
    JailSpec ..> libjail
    DatasetSpec ..> libzfs

    UnitSet ..> Error
    StartPlan ..> Error
    Client ..> Error
    Logger ..> Error
    FileWriter ..> Error
    JailSpec ..> Error
    VmSpec ..> Error
    DatasetSpec ..> Error
```

Every executable links the single `sparv` library target (plus the
`sparv_warnings` interface target); on FreeBSD `libsparv` additionally links
`libjail` and `libzfs` publicly. There are no other third-party dependencies:
the control protocol is a custom binary format over a unix socket, not D-Bus
or JSON.

## Status

Early development. Do not install it as your system's init yet: PID 1 mode
exists, but it has only been exercised in a jail, never on a real boot.

What works today:

- INI-style unit files with drop-ins (`unit.d/*.conf`)
- Dependency graph (`Requires`, `Wants`, `After`, `Before`) with cycle detection
- Service supervision for `Type=simple`, `oneshot`, `forking` (with `PIDFile`)
  and `notify` (sd_notify-compatible `NOTIFY_SOCKET`)
- `ExecStop` commands, run before the service is signalled
- Socket activation (`.socket` units with `ListenStream=`/`ListenDatagram=`,
  fds passed to services via `LISTEN_FDS`)
- Timer units (`OnBootSec=`, `OnActiveSec=`, `OnUnitActiveSec=`)
- `enable`/`disable` for `[Install]` dependencies (`WantedBy=`/`RequiredBy=`)
- Jail units via `libjail`, and services running inside them with `Jail=`
- Restart policies (`no`, `on-failure`, `always`) with exponential backoff
- Start/stop timeouts with `SIGTERM` -> `SIGKILL` escalation
- Control protocol over a unix socket (binary, no JSON, no D-Bus)
- Per-unit log files (`/var/log/sparverius/<unit>.log`)
- Raven log collector (`ravend`) with `logctl`: syslog/kernel/native message
  collection into append-only journal files, rotation, vacuuming, UDP syslog
  forwarding (see [docs/RAVEN.md](docs/RAVEN.md))
- `User`, `Group`, `Environment`, `WorkingDirectory` for services
- Per-service sandboxing: `ChrootDirectory=` and `LimitNOFILE=`
- `--target NAME` to start a target (e.g. `default.target`) at daemon startup
- `sparv-init` entry point: early `fsck`/`mount`, optional single-user shell,
  then `sparvd --pid1` (real-boot tested in a bhyve VM; the integration test
  still uses `--pid1` forced in a jail)
- bhyve VM units (`bhyve` lifecycle, `bhyvectl --destroy` cleanup)
- Device units (`.device`) driven by `devd` events: a matching event activates
  the unit and starts the units in `<device>.wants/`
- ZFS dataset units (`.zfs`): create/mount a dataset while active, unmount on stop
- Subreaper support via `procctl(PROC_REAP_ACQUIRE)` so orphaned service
  children are reaped even when `sparvd` is not PID 1
- `kqueue` based event loop

Not implemented yet (see the roadmap):

- Direct guest loading via the sys library interface (`libvmmapi` over the `vmm.ko` ioctls) — `bhyveload` will not be used
- Syslog forwarding, Capsicum sandboxing

## Building

Requirements: FreeBSD (tested on 16.0-CURRENT), CMake 3.31+, Ninja, a C++26
compiler (base clang 21 works). The unit tests are plain asserts run by
CTest, so the test suite has no external dependencies.

```sh
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=RelWithDebInfo
cmake --build build
ctest --test-dir build --output-on-failure
```

`import std;` is not enabled yet: the base toolchain does not ship a prebuilt
`std` module. The code is C++26 but uses standard headers for now. `std::expected`
and `std::format` are used throughout.

## Running

`sparvd` needs a unit directory and a writable runtime directory:

```sh
mkdir -p /tmp/sparv/run /tmp/sparv/log /tmp/sparv/units
cp contrib/units/example.service /tmp/sparv/units/

./build/bin/sparvd \
  --config-dir /tmp/sparv/units \
  --runtime-dir /tmp/sparv/run \
  --log-dir /tmp/sparv/log

# in another terminal
./build/bin/sparvctl --socket /tmp/sparv/run/control.sock ping
./build/bin/sparvctl --socket /tmp/sparv/run/control.sock list-units
./build/bin/sparvctl --socket /tmp/sparv/run/control.sock start example.service
./build/bin/sparvctl --socket /tmp/sparv/run/control.sock status example.service
./build/bin/sparvctl --socket /tmp/sparv/run/control.sock --log-dir /tmp/sparv/log logs example.service
./build/bin/sparvctl --socket /tmp/sparv/run/control.sock stop example.service
./build/bin/sparvctl --socket /tmp/sparv/run/control.sock shutdown
```

`sparvd --check-config` validates the unit directory without starting anything.

## Unit files

Units live in one directory and are named after their kind:
`*.service`, `*.jail`, `*.vm`, `*.socket`, `*.timer`, `*.target`, `*.device`,
`*.zfs`.

```ini
[Unit]
Description=Example service
Requires=multi-user.target

[Service]
Type=simple
ExecStart=/usr/local/bin/mydaemon --foreground
Environment=DEBUG=1 HOME=/var/empty
User=nobody
Restart=on-failure
RestartSec=2s
TimeoutStartSec=10
TimeoutStopSec=10

[Install]
WantedBy=multi-user.target
```

Supported `[Unit]` keys: `Description`, `Requires`, `Wants`, `After`, `Before`,
`Conflicts`, `PartOf`.

Supported `[Service]` keys: `Type`, `ExecStart`, `ExecStop`, `WorkingDirectory`,
`ChrootDirectory`, `User`, `Group`, `Jail`, `Environment`, `Restart`,
`RestartSec`, `TimeoutStartSec`, `TimeoutStopSec`, `PIDFile`,
`RemainAfterExit`, `LimitNOFILE`.

Supported `[Install]` keys: `WantedBy`, `RequiredBy`.

Supported `[Socket]` keys: `ListenStream`, `ListenDatagram`, `Service`,
`SocketMode`. Listen values are unix socket paths. A socket unit activates the
same-named `.service` (or `Service=`) when a connection arrives, passing the
listening fds with the `LISTEN_FDS`/`LISTEN_PID` protocol.

Supported `[Timer]` keys: `OnBootSec`, `OnActiveSec`, `OnUnitActiveSec`,
`Unit`. `OnUnitActiveSec` is approximated as a recurring interval from the last
elapse.

`Type=idle` is accepted and currently behaves like `Type=simple`.

`[Jail]` keys are libjail parameter names. `path` is required, `name` defaults
to the unit basename, and `persist` defaults to 1. `exec.*` keys are not
supported yet. A service with `Jail=www.jail` runs inside that jail and
implicitly requires it. Creating jails requires root.

`[VM]` keys: `Name`, `Memory`, `VCPUs`, `Disk`, `Firmware` (UEFI bootrom),
`Console` (nmdm device), `BhyvePath`, `BhyvectlPath`. The bhyve process is
supervised like a service; after it exits,
`bhyvectl --destroy --vm=<name>` cleans up the VM.

Device units are driven by `devd(8)`: `[Device]` keys are `Match` (repeatable
`key=value` patterns, all of which must match an event; values are shell globs
and the pseudo-field `event` is `attach` or `detach`) and `StopOnDetach`. A unit
without `Match=` never activates. When the device attaches, its `Wants=` units
start (enable a service into it with `WantedBy=da0.device`), so a service can be
triggered by a device:

```ini
[Device]
Match=system=DEVFS
Match=cdev=da0
```

`[Dataset]` keys for `.zfs` units: `Dataset` (required, e.g. `zroot/usr/src`),
`Create` (create it if missing) and `Mount` (default yes). While the unit is
active the dataset is mounted; stopping it unmounts the dataset. Other units
can depend on it with `Requires=zroot-usr-src.zfs` + `After=zroot-usr-src.zfs`.

List settings append across files; an empty assignment (`After=`) clears the
list. Drop-ins in `<unit>.d/*.conf` are applied in lexicographic order after the
main file.

## Design decisions

- **No cgroups**: resource control maps to jails, `rctl`/`racct`, `cpuset`,
  `setrlimit` and `rtprio`.
- **No D-Bus, no JSON**: `sparvd` speaks a compact length-prefixed binary
  protocol over a unix socket. See [docs/PROTOCOL.md](docs/PROTOCOL.md).
- **Raven, not journald**: messages collected by `ravend` go into an
  append-only record stream queried by `logctl` (see
  [docs/RAVEN.md](docs/RAVEN.md)); service output stays in plain per-unit files
  rotated by `newsyslog`, and raven can forward classic syslog over UDP.
- **No udev**: `devd` is the device event source.
- **No networking**: Sparverius does not configure or manage interfaces,
  addresses, vnet, taps or bridges. Socket units only own local unix sockets.
- **kqueue, not epoll**: the event loop and process/signal handling are native
  FreeBSD.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the internals.

## Repository layout

```
include/sparv/     public libsparv headers
src/libsparv/      library implementation
src/sparvd/        daemon
src/sparvctl/      CLI
src/ravend/        Raven log collector daemon
src/logctl/        Raven query CLI
tests/unit/        plain-assert unit tests (CTest)
tests/integration/ end-to-end smoke test
contrib/           example units, newsyslog config
docs/              architecture, protocol and Raven documentation
```

## Roadmap

- **M0** skeleton, build, protocol, tests
- **M1** service supervision, dependency transactions, control CLI, logs
- **M2** targets, socket activation, timers, notify protocol, sandboxing settings
- **M3** jail units (lifecycle, `/etc/jail.conf` import)
- **M4** bhyve VM units (lifecycle, console, disks)
- **M5** PID 1 mode: real-boot testing, shutdown/reboot polish, single-user flow
- **M6** hardening (Capsicum, fuzzing), man pages, FreeBSD port
- **M7** inetd import, tmpfiles helper
- **M8** Raven: capture service output in `sparvd`, streaming follow

## License

Not decided yet.

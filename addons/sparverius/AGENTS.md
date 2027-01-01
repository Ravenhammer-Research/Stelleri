# AGENTS.md

Instructions for AI agents and contributors working on Sparverius.

## What this project is

Sparverius is a service manager for FreeBSD in the spirit of systemd, written in
C++26. It supervises services today and is designed to manage jails and bhyve
VMs from the same unit model. It is early-stage software: do not describe it as
production-ready, and never install it as a system's init without testing a
real boot on a spare machine or VM.

Components:

- `sparvd` - daemon: kqueue event loop, supervisor, control server
- `sparvctl` - CLI client
- `ravend` - Raven log collector and journal daemon
- `logctl` - Raven query client
- `libsparv` - shared library: unit model, config parser, dependency graph,
  control protocol, process spawning, platform helpers, Raven journal format

## Build and test

The target platform is FreeBSD (developed on 16.0-CURRENT). Requirements:
CMake 3.31+, Ninja, base clang 21 (C++26). Unit tests are plain asserts
run by CTest; there is no external test framework dependency.

```sh
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Debug
cmake --build build
ctest --test-dir build --output-on-failure
```

Always run the full suite before committing. The integration test
(`tests/integration/smoke.sh`) starts a real `sparvd` and must stay fast and
hermetic: temporary directories only, no fixed paths, no root privileges.

## Code conventions

- C++26, two-space indentation, 100 columns, enforced by `.clang-format`.
  Run `clang-format -i` on every touched C++ file.
- Use `sparv::Result<T>` (`std::expected<T, sparv::Error>`) for fallible
  operations. Do not throw for operational errors.
- Prefer `std::format` in library code. The CLI uses `printf` for tabular output.
- The daemon is single-threaded: never block the event loop. Long-running work
  belongs in child processes or must be made async deliberately.
- Keep FreeBSD-specific code in `src/libsparv/platform.cpp` behind
  `#ifdef __FreeBSD__`, with a portable fallback where practical.
- Unit tests (`tests/unit/`) are plain asserts: `CHECK_*`/`REQUIRE_*` from
  `tests/unit/check.hpp`, one executable with its own `main()` per file,
  registered with CTest as `unit_<name>`. No external test framework.
  Every parser or graph change needs a test.

## Project-specific gotchas

- `requires` is a C++ keyword: the `Unit` field is `requires_units`.
- Signal dispositions survive `execve`. `spawn()` resets `SIGTERM`, `SIGINT`
  and `SIGPIPE` in the child; do not remove that.
- `spawn()` starts the child with `setsid()`, not just a new process group:
  services must not inherit the daemon's controlling terminal, or a console
  getty is stopped with `SIGTTIN` when it opens the tty.
- As PID 1, `sparvd` must give up the console as its controlling terminal
  (`TIOCNOTTY`): getty's `TIOCSCTTY` fails with `EPERM` while PID 1 owns it.
  Console output keeps working through the open descriptors.
- `sparvd` sets `SIGTERM`/`SIGINT` to `SIG_IGN` on purpose so `kqueue`
  (`EVFILT_SIGNAL`) receives them.
- The control protocol is a custom binary format, deliberately not JSON and
  not D-Bus. Do not add a JSON dependency. See `docs/PROTOCOL.md`.
- Raven is the log store: `ravend` collects kernel/syslog/native messages into
  append-only record files queried by `logctl` (see `docs/RAVEN.md`). Keep it a
  record stream, not a database. Service stdout/stderr still goes to plain
  per-unit files rotated by `newsyslog`.
- The pid file and control socket must belong to the final process:
  `--daemonize` happens before `Manager::initialize()`.
- Spawned children close all descriptors above stdio with `close_range(2)`
  except the exec error pipe; that pipe must survive until `execve`.
- Use FreeBSD primitives first: `kqueue`, `procctl`, jails, `rctl`, `devd`,
  `getpeereid`, Capsicum.

## Repository layout

```
include/sparv/     public libsparv headers
src/libsparv/      library implementation
src/sparvd/        daemon (manager.hpp/.cpp, main.cpp)
src/sparvctl/      CLI
src/ravend/        Raven log collector daemon
src/logctl/        Raven query CLI
tests/unit/        plain-assert unit tests (CTest)
tests/integration/ end-to-end smoke test
contrib/           example units, newsyslog config
docs/              architecture, protocol and Raven documentation
```

## Current state and roadmap

Implemented: unit parsing with drop-ins, dependency graph and transactions,
service supervision (`simple`, `oneshot`, `forking` with `PIDFile`, `notify` via
`NOTIFY_SOCKET`, `idle` as `simple`), `ExecStop`, socket activation
(`ListenStream`/`ListenDatagram`, `LISTEN_FDS` fd passing), timers
(`OnBootSec`, `OnActiveSec`, `OnUnitActiveSec`), `enable`/`disable`, jail units
via libjail and services running inside jails (`Jail=`), bhyve VM units
(lifecycle and `bhyvectl` cleanup, fake-bhyve integration test), device units
driven by devd events (`.device`), ZFS dataset units (`.zfs`), per-service
`ChrootDirectory`/`LimitNOFILE`, restart
backoff, timeouts, `--target` startup, binary control protocol, per-unit logs,
reaper/subreaper, `sparvctl`, Raven log collection (`ravend`, `logctl`),
newsyslog config, docs. `sparv-init` prepares early
boot and hands over to `sparvd --pid1`; PID 1 mode has been real-boot tested
in a bhyve VM (the integration test uses `--pid1` forced inside a jail).

Not implemented yet:

- **M2** Capsicum (requires privilege separation in the daemon)
- **M3 (partial)** `/etc/jail.conf` import, `exec.*` jail commands
- **M4 (partial)** bhyveload, real guest boot test
- **M5 (partial)** PID 1 mode: real-boot testing, shutdown/reboot polish,
  single-user flow
- **M6** hardening (Capsicum, fuzzing), man pages, FreeBSD port
- **M7** inetd import, tmpfiles helper

## Commit style

Imperative subject line, short and specific. Mention behaviour changes and
known limitations in the body when relevant. Never commit `build/` output.

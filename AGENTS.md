# AGENTS.md

Guidance for anyone (human or agent) working on stelleri.

## Hard rules

- Target is FreeBSD. Use FreeBSD system headers and APIs.
- C++26 (`-std=c++26`), built with Clang. No C++ extensions beyond what the
  configured compiler accepts; gate optional features with feature checks.
- Never use `system()`, `popen()`, `exec*()`, `posix_spawn()`, or any shell.
  Kernel configuration goes through `ioctl(2)`, `PF_ROUTE` sockets, `ipfw`
  control sockets, or other kernel interfaces.
- Dependencies live in `3rdparty/` as `git subtree` imports. Do not add git
  submodules. Do not modify anything in `3rdparty/` (no hand-edits, no local
  patches/deltas in vendored source); patch upstream instead or wrap it. The
  only exception ever allowed was adding SCTP support to libnetconf2 (documented
  delta; see `docs/libnetconf2-sctp-delta.md`).
- Prefer the `-cpp` bindings (`libyang-cpp`, `libnetconf2-cpp`). If a binding is
  missing, isolate the C API use in a small wrapper with a comment explaining
  why. Known gaps: libnetconf2-cpp only binds the NETCONF client (the server in
  `src/netconf/` wraps the C API), and replies need libyang's C API for RPC
  output nodes.
- Do not read or write configuration by running `ifconfig`, `route`, `ipfw`,
  `sysrc`, or similar tools.
- HARD RULE (Paige): the shrike client only speaks NETCONF, with one
  exception: LLDP discovery of peer stelleri instances. The client CAN
  do LLDP to find stelleri instances — `src/client/Lldp.cpp`
  (`discoverInstances()`, module-level `discover_instances` in the
  CPython bindings, shrike `show instances`) queries the local lldpd
  directly, independently of any NETCONF session, and the client
  library links the lldpd client library (`lldpctl`) for that alone.
  That exception covers discovery only. Everything else: no ioctls, no
  direct kernel access of any kind in shrike, the CPython bindings, or
  `src/client/` — no kernel sockets, no `PF_ROUTE`, no sysctls, no
  `/dev/` nodes, and no lldpd control socket for any other purpose
  (advertising this instance included: that is LLDP configuration
  written to the server over NETCONF). Anything else the client needs
  is read from or written to the server as NETCONF
  operational/configuration data; the daemon side (`src/kernel/`,
  `src/plugins/`) is the only other place that talks to the kernel or
  lldpd. The client library must not link the kernel wrappers.
- DO NOT FUCKING USE XML STRINGS TO SUBSTITUTE YANG. Never hand-assemble XML
  text (or string templates that look like it) as a stand-in for YANG data:
  build edits and operational trees as libyang data nodes, and read replies
  as libyang data trees, in C++ via the `-cpp` bindings and in shrike via
  structured client-library results. Do not use XML strings at all; if a case
  appears to require XML, stop and refuse that work and report it.
- Before inventing or augmenting any YANG, research all existing IETF,
  IANA, OpenConfig and IEEE YANG models for coverage: the YangModels/yang
  `standard/ietf` (RFC) and `standard/iana` listings, the RFC index, the
  OpenConfig models (openconfig/public) and the IEEE 802 YANG models.
  OpenConfig and IEEE are acceptable standard sources on the same footing
  as IETF/IANA. If a standard module
  covers the data, use it; augment it only for the FreeBSD-specific
  remainder no standard module models. A new local module or leaf needs a
  stated reason, recorded where the module is introduced (commit message
  and `yang/README.md`), naming what was checked and why it does not cover
  the data. Do not bundle a standard module that nothing populates.

## Layout

- `src/core/` - datastore, NACM, schema context/mount, yang-library, logger (`Log.hpp`)
- `src/netconf/` - NETCONF server, sessions and subscriptions (client glue
  is in `src/client/`)
- `src/kernel/` - thin, testable wrappers around FreeBSD kernel interfaces
  (and the lldpd control socket)
- `src/plugins/` - YANG-to-kernel providers (system, hardware, interfaces,
  routing, firewall, LLDP, wireless, netgraph, vnet, jail, vm, zfs;
  jail/vm/zfs lifecycle goes through the sparverius IPC, see
  `docs/sparverius-ipc.md` for the ownership split)
- `src/client/` - NETCONF client session and LLDP instance discovery
  used by shrike and the Python bindings; NETCONF only except LLDP
  discovery of peer stelleri instances against the local lldpd
  (`Lldp.cpp`, see hard rules). Advertising is an LLDP configuration
  edit over NETCONF
- `addons/shrike/` - the shrike CLI shell (Python; vendored prompt_toolkit,
  rich, wcwidth). Never parse XML there and never shell out to UNIX
  commands: unknown input is an error, everything goes through the
  `stelleri` client library.
- `addons/cpython/` - pybind11 bindings for the client library
- `yang/` - bundled models; `ietf/`, `iana/`, `libyang/` and `libnetconf2/`
  are upstream copies, `openconfig/` holds the OpenConfig models,
  the local modules are split by domain: `stelleri-if-type`,
  `stelleri-interfaces`, `stelleri-routing`, `stelleri-fib`,
  `stelleri-ipfw`, `stelleri-sctp-server`, `stelleri-wireless`,
  `stelleri-netgraph`, `stelleri-vnet`, `stelleri-jail`, `stelleri-vm`,
  `stelleri-zfs` and `stelleri-system` (no single `stelleri`
  module, no local notifications module)
- `tests/` - GoogleTest unit tests; privileged integration tests are opt-in

## Build and test

```sh
cmake --preset default
cmake --build --preset default
ctest --preset default
```

Presets: `default` (Debug, `build/`), `release` (Release,
`build-release/`) and `asan` (Debug + ASan/UBSan no-recover,
`build-asan/`), each with build/test presets. FreeBSD only: kernel and
plugin targets build unconditionally.

Privileged tests (they change interfaces, routes and firewall state) are only
run when `STELLERI_PRIVILEGED_TESTS=1` and the test runs as root:

```sh
sudo STELLERI_PRIVILEGED_TESTS=1 ./build/tests/stelleri-privileged-tests
```

## Design notes worth knowing

- FreeBSD stores the FIB per process, not per socket. All `setfib()` calls go
  through `FibScope` in `src/kernel/Route.cpp`; any new socket creation that
  cares about FIB must use the same path.
- Network instances are plain ietf-network-instance: the mandatory
  `root-type` choice is `vrf-root`/`vsi-root`/`vv-root` schema-mount
  points, and the only local addition is the `stelleri-fib:fib` leaf
  (the FreeBSD FIB number). There is no local root-type case.
  `vrf-root` schema-mount is supported; `vsi-root`/`vv-root` are
  registered in core but not fully implemented by plugins. Do not
  enable cwd search in libyang to make unsupported cases "work".
- ipfw sets named by `stelleri-ipfw:ipfw-set` (or inherited from a network
  instance's `stelleri-ipfw:firewall-set` for mounted ACLs) are owned by
  stelleri and rebuilt on commit. Never point two ACLs at one set.
- Firewall reconfiguration never opens a default-deny window:
  `FirewallPlugin::apply` installs the `IpfwAllowGuard` accept-all
  rule (rule 1, reserved set 31) before deleting/rebuilding sets
  or flipping `net.link.ether.ipfw`, and removes it last. Kernel
  modules are loaded on demand by `kernel::ensureModule`
  (`src/kernel/Module.cpp`, kldload(2), never a shell): clone
  drivers, netgraph node types, carp, ipfw_nat/dummynet. Loading
  ipfw itself first sets the `net.inet.ip.fw.default_to_accept=1`
  kenv so the default rule is accept and loading the module can
  never cut existing connectivity; deny policy comes from
  configured rules. Tests clean up firewall state through `plugin.apply`, never
  raw `deleteSet` after an eth ACL (that leaves ether ipfw on with
  no allow rules).
- Dependencies are pinned upstream tags. Update with `git subtree pull`.
- Schema mount: the ext-data callback serves the consolidated operational
  datastore (like sysrepo's sr_ly_ext_data_clb), never a hand-built XML string.
  Mount mode and mounted yang-library come from operational data. There is
  no inline fallback: absent schema-mount operational data is a hard parse
  failure. The Datastore provisions that data before mounted data is
  parsed (schema-mounts shared-schema entries with parent-reference and
  namespace mappings, plus a yang-library below every mount instance,
  identical content-id everywhere), the schema-mounts file loads first,
  shared contexts are created, and instance files then parse under
  OperationalScope.
- Shared mount contexts are created from operational data before configuration
  is parsed. When schema-mount operational data changes while mounted data
  exists, the migration is deferred to Datastore::tick() between RPCs: all
  datastores are serialized, every tree referencing the old contexts is dropped,
  contexts are rebuilt from operational data, and the trees are reparsed.
- Never change the shared libyang context after data trees exist: implementing
  new modules invalidates schema pointers in already parsed data. The daemon
  starts the NETCONF server (which loads its modules) before loading startup
  data for this reason.
- Build edits and operational trees as libyang data nodes; never hand-assemble
  XML text. Do not use XML strings at all; if a case appears to require XML,
  stop and refuse that work and report it. The same goes for shrike: it must
  consume structured client-library results, not XML.
- `<operational>` (NMDA get-data) is the merged running + state view per
  RFC 8342, not the state-only tree. `Datastore::getOperational` remains the
  state-only accessor used by tests.
- lldpd is built from `3rdparty/lldpd` by CMake (`cmake/Lldpd.cmake`)
  together with its control-socket users (the daemon-side kernel
  wrappers, `src/kernel/Lldpd.cpp`, and client LLDP instance
  discovery, `src/client/Lldp.cpp`): its control protocol marshals C
  structs, so a ports lldpd daemon must never be paired with our daemon
  or client library (or vice versa). Keep `LLDPD_VERSION` in
  `cmake/Lldpd.cmake` in sync with the subtree tag.
- Persisted datastores print in explicit with-defaults mode: implicit
  defaults written to disk would be parsed back as explicit configuration
  (that is how NACM silently became enforcing once). Explicitly-set leaves
  are kept.
- The `wheel` group administers by default: `Nacm` permits its members
  unless a configured rule denies them. Root gets no special pass beyond
  group membership (for UNIX-socket sessions the subject's system groups
  are used when `enable-external-groups` is on).
- SSH endpoints will never be implemented, and plain SCTP does not exist.
  stellerid serves the UNIX socket plus optional DTLS-over-SCTP listeners.
  libnetconf2 carries that transport as a local delta
  (`NC_TI_SCTP_DTLS`, `session_{server,client}_sctp.c`). DTLS (OpenSSL
  backend only, custom datagram BIO in `session_openssl.c`, 1.2 floor)
  requires a client certificate that names the username sent inside the
  tunnel; the preamble is always username line + password line (empty
  when none), and a PAM password is checked only when a PAM service is
  configured (a non-empty password without PAM is rejected). SCTP
  listeners still bypass the YANG endpoint choice and register in the
  server bind registry (`nc_server_add_sctp_listener`); the proper
  endpoint transport is the `stelleri-sctp-server` module, to be wired
  through when upstreaming. No libssh: stelleri never uses libssh — no
  SSH endpoint exists, no SSH session path ever runs, and nothing in
  `src/` or the addons calls libssh; do not add code that uses it.
  Build coupling, explicitly: the delta is compiled under libnetconf2's
  `ENABLE_SSH_TLS` guard, so the build keeps it ON (OpenSSL backend
  forced via `CMAKE_DISABLE_FIND_PACKAGE_MbedTLS`), and that guard
  requires and links libssh/libcurl (OpenSSL and PAM are genuinely used
  by DTLS). libssh/libcurl staying linked is that guard's side effect,
  not a stelleri dependency: do not modify the libnetconf2 subtree to
  drop them — decoupling the delta from the guard is upstreaming work.
  See `docs/libnetconf2-sctp-delta.md`.
- `Datastore::loadStartup()` loads startup and reconciles it into the kernel at
  boot (including plugin-owned baseline such as loopback via
  `InterfacesPlugin::ensureLoopback()`). `stellerid --wait-online` only checks
  that the daemon is serving NETCONF; Sparverius must not inspect interfaces,
  addresses or routes.
- The libnetconf2 SCTP/DTLS support is a local delta inside the
  `3rdparty/libnetconf2` subtree: not upstreamed (that needs a CESNET MR,
  not done), but recorded as a patch series in
  `docs/libnetconf2-sctp-delta.md`. It is the one documented exception to
  the no-hand-edit rule. Before the next `git subtree pull` of
  libnetconf2, follow that document's checklist; a plain pull drops the
  transport. Do not copy this pattern to other subtrees.
- Subscriptions are RFC 8639 subscribed-notifications + RFC 8641
  yang-push. No RFC 5277 `create-subscription`, no local route-change
  notification, no kernel-routes container: kernel routes are operational
  data under `/ietf-routing:routing/ribs/rib/routes`, observed by
  yang-push.

## Logging

- All daemon logging goes through `src/core/Log.hpp`
  (`stelleri::Logger`, modelled on sparverius's libsparv
  Logger): `logDebug`/`logInfo`/`logWarning`/`logError` with a
  `std::format` message. No `fprintf`/`printf` for logging in
  `src/`; the only exception is `stellerid --help`/usage text
  in `src/daemon/main.cpp`, which is output, not a log record.
- Sinks: a normal `stellerid` run logs to syslog(3) (ident
  `stellerid`, `LOG_PID | LOG_DAEMON`). Test/debug mode logs
  to stdout (debug/info) and stderr (warning/error):
  `stellerid --debug`, `STELLERI_DEBUG=1`, `--wait-online`
  (a foreground probe), and any process that never configures
  the default logger — the unit tests included, so library
  warnings stay visible there instead of vanishing into
  syslog. `--log-level LEVEL` (debug/info/warning/error)
  sets the minimum level; default info, debug with `--debug`.
- Messages carry no `stellerid:`/`warning:` prefix of their
  own: syslog's ident and the console formatter add it. A
  message with embedded newlines is emitted as one record
  per line.

## Style

- RAII for every kernel handle; no raw `close()` on happy paths.
- Errors as `std::expected<T, Error>`; no exceptions across C boundaries.
- Keep kernel wrappers free of YANG knowledge, and plugins free of raw syscalls.
- Do not cast unused values to `(void)`; use `[[maybe_unused]]` or another explicit annotation.
- Use `std::format` instead of string concatenation (do not use `+` to build strings).
- Add a test for every rule encoder and datastore operation.
- Tests use real GoogleTest (`find_package(GTest REQUIRED)`),
  never a hand-rolled gtest shim or fake `gtest.h` header.
  Plain asserts only where GoogleTest genuinely cannot go.

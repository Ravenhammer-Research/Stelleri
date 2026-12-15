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
  submodules. Do not hand-edit vendored code; patch upstream instead or wrap it.
- Prefer the `-cpp` bindings (`libyang-cpp`, `libnetconf2-cpp`). If a binding is
  missing, isolate the C API use in a small wrapper with a comment explaining
  why. Known gaps: libnetconf2-cpp only binds the NETCONF client (the server in
  `src/netconf/` wraps the C API), and replies need libyang's C API for RPC
  output nodes.
- Do not read or write configuration by running `ifconfig`, `route`, `ipfw`,
  `sysrc`, or similar tools.

## Layout

- `src/core/` - datastore, sessions, subscriptions, schema handling
- `src/netconf/` - NETCONF server and client glue
- `src/kernel/` - thin, testable wrappers around FreeBSD kernel interfaces
- `src/plugins/` - YANG-to-kernel providers (interfaces, routing, firewall)
- `yang/` - bundled models; `ietf/`, `iana/`, `libyang/` and `libnetconf2/`
  are upstream copies, `stelleri@*.yang` holds local augmentations
- `tests/` - GoogleTest unit tests; privileged integration tests are opt-in

## Build and test

```sh
cmake --preset default
cmake --build --preset default
ctest --preset default
```

Privileged tests (they change interfaces, routes and firewall state) are only
run when `STELLERI_PRIVILEGED_TESTS=1` and the test runs as root:

```sh
sudo STELLERI_PRIVILEGED_TESTS=1 ./build/tests/stelleri-privileged-tests
```

## Design notes worth knowing

- FreeBSD stores the FIB per process, not per socket. All `setfib()` calls go
  through `FibScope` in `src/kernel/Route.cpp`; any new socket creation that
  cares about FIB must use the same path.
- Network instances use `stelleri:fib-root`, a local case of the mandatory
  `root-type` choice. Schema-mount cases (`vrf-root`, ...) are not supported
  yet; do not enable cwd search in libyang to make them "work".
- ipfw sets named by `stelleri:ipfw-set` are owned by stelleri and rebuilt on
  commit. Never point two ACLs at one set.
- Dependencies are pinned upstream tags. Update with `git subtree pull`.
- Schema mount: the ext-data callback serves the consolidated operational
  datastore (like sysrepo's sr_ly_ext_data_clb), never a hand-built XML string.
  Mount mode and mounted yang-library come from operational data. The inline
  fallback when no operational data exists is only for schema-only tests.
- Shared mount contexts are created from operational data before configuration
  is parsed. When schema-mount operational data changes while mounted data
  exists, the migration is deferred to Datastore::tick() between RPCs: all
  datastores are serialized, every tree referencing the old contexts is dropped,
  contexts are rebuilt from operational data, and the trees are reparsed.
- Never change the shared libyang context after data trees exist: implementing
  new modules invalidates schema pointers in already parsed data. The daemon
  starts the NETCONF server (which loads its modules) before loading startup
  data for this reason.

## Style

- RAII for every kernel handle; no raw `close()` on happy paths.
- Errors as `std::expected<T, Error>`; no exceptions across C boundaries.
- Keep kernel wrappers free of YANG knowledge, and plugins free of raw syscalls.
- Add a test for every rule encoder and datastore operation.

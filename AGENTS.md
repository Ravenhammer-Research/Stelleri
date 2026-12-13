# AGENTS.md

Guidance for anyone (human or agent) working on netrepo.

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
  why.
- Do not read or write configuration by running `ifconfig`, `route`, `ipfw`,
  `sysrc`, or similar tools.

## Layout

- `src/core/` - datastore, sessions, subscriptions, schema handling
- `src/netconf/` - NETCONF server and client glue
- `src/kernel/` - thin, testable wrappers around FreeBSD kernel interfaces
- `src/plugins/` - YANG-to-kernel providers (interfaces, routing, firewall)
- `yang/` - bundled models; `yang/ietf` and `yang/iana` are upstream copies
- `tests/` - GoogleTest unit tests; privileged integration tests are opt-in

## Build and test

```sh
cmake --preset default
cmake --build --preset default
ctest --preset default
```

Privileged tests (they change interfaces, routes and firewall state) are only
run when `NETREPO_PRIVILEGED_TESTS=1` and the test runs as root.

## Style

- RAII for every kernel handle; no raw `close()` on happy paths.
- Errors as `std::expected<T, Error>`; no exceptions across C boundaries.
- Keep kernel wrappers free of YANG knowledge, and plugins free of raw syscalls.
- Add a test for every rule encoder and datastore operation.

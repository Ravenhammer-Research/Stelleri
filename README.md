# netrepo

A sysrepo-style YANG configuration datastore and NETCONF server for FreeBSD
system networking, built in C++26.

netrepo stores configuration described by IETF and IANA YANG models and applies
it to the running system through kernel interfaces only: `ioctl(2)`, the
`PF_ROUTE` routing socket, and the `ipfw` raw-socket control interface. It never
forks, executes, or pipes to external programs.

## Scope

- Interfaces and addresses: `ietf-interfaces`, `ietf-ip`, `iana-if-type`
- Routing and network instances: `ietf-routing`, `ietf-ipv4-unicast-routing`,
  `ietf-ipv6-unicast-routing`, `ietf-network-instance`, `iana-routing-types`
- Firewall: `ietf-access-control-list`, `ietf-packet-fields` mapped to `ipfw`
- NETCONF access over SSH/TLS through libnetconf2

## Architecture

```
3rdparty/        vendored dependencies (git subtrees)
yang/            IETF/IANA models plus netrepo-specific models
src/core/        schema context, datastores, sessions, subscriptions
src/netconf/     NETCONF server on libnetconf2
src/kernel/      no-exec kernel layer (ioctl, routing socket, ipfw socket)
src/plugins/     interfaces, routing, firewall providers
src/daemon/      netrepod entry point and configuration
tests/           unit and integration tests
rc.d/            FreeBSD service scripts
```

The datastore keeps `running`, `startup` and `candidate` trees of libyang data
with per-session locking, edit-config via libyang operations, commit through
plugin subscriptions, and operational data pulled from the kernel on demand.

## Building

Requirements: FreeBSD 15/16, Clang 18+ (C++26), CMake 3.25+, Ninja, pkg-config,
PCRE2, OpenSSL and libssh.

```sh
cmake --preset default
cmake --build --preset default
```

## Design rules

- No `exec`, `system`, `popen`, or shelling out, ever.
- Kernel interaction uses `ioctl`, `PF_ROUTE` sockets and the `ipfw` control
  socket, with system headers.
- The C++ bindings (`libyang-cpp`, `libnetconf2-cpp`) are the primary API;
  the C libraries are used only where the bindings expose no equivalent.
- Dependencies are vendored with `git subtree`, never submodules.

# TODO

## Foundation
- [ ] Vendor libyang, libyang-cpp, libnetconf2, libnetconf2-cpp as subtrees
- [ ] Top-level CMake build with C++26, presets, install rules
- [ ] YANG module bundle (IETF/IANA) and schema context loading
- [ ] Datastore: running/startup/candidate, locking, edit-config, commit
- [ ] Subscription API for operational data and configuration callbacks
- [ ] Persistence of the startup datastore

## NETCONF
- [ ] Server on libnetconf2 over SSH and TLS
- [ ] get, get-config, get-data, edit-config, edit-data, commit, discard, lock
- [ ] Capabilities and ietf-yang-library reporting
- [ ] NACM enforcement (ietf-netconf-acm)

## Kernel and plugins
- [ ] Interfaces plugin: flags, MTU, description, IPv4/IPv6 addresses via ioctl
- [ ] Routing plugin: routes and FIB-backed network instances via PF_ROUTE
- [ ] Firewall plugin: ietf-access-control-list to ipfw rules
- [ ] Operational data: interface state, routes, ipfw counters
- [ ] Notification stream for kernel events

## Daemon and ops
- [ ] netrepod config file, logging, privileges
- [ ] rc.d script
- [ ] Documentation and examples
- [ ] Privileged integration test suite

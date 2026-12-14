# TODO

## Foundation
- [x] Vendor libyang, libyang-cpp, libnetconf2, libnetconf2-cpp as subtrees
- [x] Top-level CMake build with C++26, presets, install rules
- [x] YANG module bundle (IETF/IANA/libyang/libnetconf2) and schema context loading
- [x] Datastore: running/startup/candidate, locking, edit-config, commit
- [x] Subscription API for operational data and configuration callbacks
- [x] Persistence of the startup datastore
- [x] Confirmed commit with timeout rollback, persist/persist-id and cancel-commit
- [ ] rollback-on-error with full kernel rollback for edit-config
- [x] validate RPC
- [ ] Partial locks
- [ ] Datastore notifications (sysrepo-style subscriptions)
- [x] Operational datastore (NMDA edit-data/get-data, plugin state, generated yang-library)
- [x] Per-module operational data ownership and per-module persistence
- [x] Schema mount fed from the operational datastore (inline and shared-schema)
- [x] Rebuild shared mount contexts when schema-mount operational data changes (refused while mounted data exists)
- [ ] Full context upgrade with data migration (changes are refused while mounted data exists)
- [x] Auto-provision yang-library for new mount instances once a shared context exists
- [x] Dependency-ordered operational consolidation and loading
- [ ] Full modinfo consolidation with data handles and permissions

## NETCONF
- [x] Server on libnetconf2 over SSH
- [x] get, get-config, get-data, edit-config, commit, discard, lock, unlock, copy-config
- [x] edit-data (NMDA)
- [x] Subtree filtering
- [x] with-defaults handling (all four modes)
- [x] kill-session
- [ ] session limits and idle timeouts
- [x] NACM protocol-operation (exec) enforcement
- [x] NACM data-node read/write enforcement
- [x] NACM notification filtering
- [ ] TLS transport

## Kernel and plugins
- [x] Interfaces plugin: flags, MTU, description, IPv4/IPv6 addresses via ioctl
- [x] Routing plugin: static routes per FIB via PF_ROUTE
- [x] Firewall plugin: ietf-access-control-list to ipfw rules
- [x] Operational data: interface oper-status, index, MAC, speed and RFC 8343 statistics
- [x] Operational data: ipfw counters mapped to ACL statistics
- [ ] Operational data: kernel routes
- [x] Route notifications through the routing socket (PF_ROUTE monitor, create-subscription, NETCONF delivery)
- [x] Create/destroy clone interfaces (epair, vlan, ...) from YANG
- [ ] Interface media, capabilities and neighbor (ARP/NDP) configuration
- [x] Notification subtree filters for subscriptions
- [ ] XPath filters on create-subscription (blocked upstream: libnetconf2 drops the attributes; needs a libyang/libnetconf2 patch)
- [x] Notification replay (startTime/stopTime over a bounded log)
- [ ] Notification stream metadata (custom streams)
- [x] Schema-mount support for vrf-root / vsi-root / vv-root (inline and shared-schema)
- [x] Schema-mount shared-schema mount points from operational data
- [ ] ipfw NAT and dummynet mapping
- [ ] ACL ingress/egress attachment points
- [x] Apply ACLs mounted below vrf-root (inherits netrepo:firewall-set from the network instance)

## Daemon and ops
- [x] netrepod, CLI flags and graceful shutdown
- [x] rc.d script
- [x] README, TODO, AGENTS.md
- [ ] Config file (currently flags only)
- [ ] Privilege separation (NETCONF as unprivileged user, kernel worker as root)
- [ ] Logging to syslog with levels
- [ ] Packaging files for FreeBSD ports
- [ ] Example NETCONF sessions and YANG payloads under examples/

## Testing
- [x] Datastore unit tests
- [x] ipfw encoder unit tests
- [x] Interface read-only tests
- [x] Network-instance FIB mapping test
- [x] Opt-in privileged kernel tests
- [ ] NETCONF end-to-end test harness
- [ ] Fuzzing of YANG/NETCONF input

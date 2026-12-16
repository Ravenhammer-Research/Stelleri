# TODO

## Foundation
- [x] Vendor libyang, libyang-cpp, libnetconf2, libnetconf2-cpp as subtrees
- [x] Vendor lldpd (daemon and client library built by CMake), libevent, and the remaining build dependencies (xxhash, libcbor, PCRE2)
- [x] Top-level CMake build with C++26, presets, install rules
- [x] YANG module bundle (IETF/IANA/libyang/libnetconf2) and schema context loading
- [x] Datastore: running/startup/candidate, locking, edit-config, commit
- [x] Subscription API for operational data and configuration callbacks
- [x] Persistence of the startup datastore
- [x] Confirmed commit with timeout rollback, persist/persist-id and cancel-commit
- [x] rollback-on-error for edit-config and plugin rollback on failed commit
- [x] validate RPC
- [x] Datastore notifications (sysrepo-style subscriptions)
- [x] Operational datastore (NMDA edit-data/get-data, plugin state, generated yang-library)
- [x] Per-module operational data ownership and per-module persistence
- [x] Schema mount fed from the operational datastore (inline and shared-schema)
- [x] Full context upgrade with data migration (deferred to between RPCs)
- [x] Auto-provision yang-library for new mount instances once a shared context exists
- [x] Dependency-ordered operational consolidation and loading
- [x] Full modinfo consolidation with data handles and permissions

## NETCONF
- [x] Server on libnetconf2 over a UNIX socket (no SSH/TLS transport)
- [x] get, get-config, get-data, edit-config, commit, discard, lock, unlock, copy-config
- [x] edit-data (NMDA)
- [x] Subtree filtering
- [x] with-defaults handling (all four modes)
- [x] kill-session
- [x] session limits and idle timeouts
- [x] NACM protocol-operation (exec) enforcement
- [x] NACM data-node read/write enforcement
- [x] NACM notification filtering
- [x] Built-in wheel administrator rule-list (explicit rules still win)
- [x] SCTP and DTLS-over-SCTP transports inside libnetconf2 (plain SCTP
  listener/client, DTLS with mutual certs and optional PAM password auth)
- [ ] SSH/TLS endpoints configured in stellerid (the library builds with
  them enabled; stellerid serves UNIX + SCTP/DTLS listeners)

## Kernel and plugins
- [x] Interfaces plugin: flags, MTU, description, IPv4/IPv6 addresses via ioctl
- [x] Routing plugin: static routes per FIB via PF_ROUTE
- [x] Firewall plugin: ietf-access-control-list to ipfw rules
- [x] Operational data: interface oper-status, index, MAC, speed and RFC 8343 statistics
- [x] Operational data: ipfw counters mapped to ACL statistics
- [x] Operational data: kernel routes (stelleri:kernel-routes)
- [x] Route notifications through the routing socket (PF_ROUTE monitor, create-subscription, NETCONF delivery)
- [x] Create/destroy clone interfaces (epair, vlan, ...) from YANG
- [x] Neighbor (ARP/NDP) configuration via netlink
- [x] Interface media and capabilities configuration
- [x] Notification subtree filters for subscriptions
- [x] XPath filters on create-subscription
- [x] Notification replay (startTime/stopTime over a bounded log)
- [x] Schema-mount support for vrf-root / vsi-root / vv-root (inline and shared-schema)
- [x] Schema-mount shared-schema mount points from operational data
- [x] LLDP plugin: openconfig-lldp global and per-interface config to lldpd
- [ ] Operational data: LLDP neighbors under /lldp/interfaces/interface/neighbors
- [ ] ipfw NAT and dummynet mapping
- [x] ACL ingress/egress attachment points
- [x] Apply ACLs mounted below vrf-root (inherits stelleri:firewall-set from the network instance)

## Daemon and ops
- [x] stellerid, CLI flags and graceful shutdown
- [x] README, TODO, AGENTS.md
- [x] Example YANG payloads under examples/
- [ ] Example NETCONF session transcripts

## CLI (shrike)
- [x] Modes, completion, help topics and examples; no shell-out for unknown commands
- [x] Commit of interface settings (description, enabled, mtu)
- [x] LLDP discovery (`show instances`) and configuration (`protocols lldp`, Junos `set`/`delete`)
- [ ] Broader Cisco/Junos/FRR dialect coverage (routing, ACLs, deletes of interface settings)

## Testing
- [x] Datastore unit tests
- [x] ipfw encoder unit tests
- [x] Interface read-only tests
- [x] Network-instance FIB mapping test
- [x] Opt-in privileged kernel tests
- [x] NETCONF end-to-end test harness (in-process, UNIX socket)

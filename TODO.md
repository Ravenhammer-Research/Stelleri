# TODO

> Testing constraint (for now): verify over the NETCONF UNIX socket only
> (`/var/run/stelleri/netconf.sock`, sparv). No SCTP/DTLS sign-off yet.
>
> Decision: **SSH endpoints will never be implemented.** stellerid serves
> the UNIX socket plus optional DTLS-over-SCTP listeners only. **Plain SCTP
> (no TLS) is not supported; SCTP listeners require DTLS with certificates
> (self-signed is fine).** Note the build currently forces libnetconf2
> `ENABLE_SSH_TLS=ON` and the local SCTP sources live inside that guard, so
> "no SSH" needs an explicit build decision (see Transports/build below),
> not just dropping a checkbox.

## Foundation
- [x] Vendor libyang, libyang-cpp, libnetconf2, libnetconf2-cpp as subtrees
- [x] Vendor lldpd (daemon and client library built by CMake), libevent, and the remaining build dependencies (xxhash, libcbor, PCRE2)
- [x] Top-level CMake build with C++26, presets, install rules
- [x] YANG module bundle (IETF/IANA/libyang/libnetconf2) and schema context loading
- [x] Datastore: running/startup/candidate, locking, edit-config, commit
  - [x] Release all session locks on session close (currently `sessionClosed()` never touches `m_locks`; a disconnected locker wedges the datastore until restart)
  - [x] Enforce the startup lock or drop the claim (currently only Candidate/Operational/Running-at-commit are checked)
- [x] Subscription API for operational data and configuration callbacks (running-commit path only)
  - [x] Fire operational/candidate/startup change subscriptions (currently accepted but never fired; every production `ModInfo` is Running, plugins are invoked directly by `reconcileLocked()`, never via subscriptions)
- [x] Persistence of the startup datastore (explicit with-defaults printing is correct)
- [x] Confirmed commit with timeout rollback, persist/persist-id and cancel-commit
  - [x] Owner checks on plain confirm/cancel; fix persist-write-failure reported as RPC failure after the commit took effect
- [x] rollback-on-error for edit-config and plugin rollback on failed commit
  - [x] NETCONF `rollback-on-error` must roll back only the failed edit (currently `discard()` resets the entire candidate, losing prior uncommitted edits)
  - [x] Surface plugin rollback failures (currently `(void)`-discarded in `reconcileLocked()`)
- [x] validate RPC (Datastore-level; no wire test yet, see Testing)
- [x] Datastore notifications (sysrepo-style subscriptions, running-commit path)
  - [x] Deliver Update/Change/Abort on rollback paths (currently Done only); notify on `discard()`/`copyConfig()`/`editData()`
- [x] Operational datastore (NMDA edit-data/get-data, plugin state, generated yang-library)
  - [x] Make `editData()` atomic (restore on failure, like `editConfig`) and validated (currently passes `validate=false` and persists invalid operational edits)
- [x] Per-module operational data ownership and per-module persistence (internal split/consolidate/persist)
  - [x] Public per-module API is dead: `getModuleData()`/`setModuleData()`/`operationalModules()` have no callers and `setModuleData()` bypasses validation/migration/generation; implement properly or remove
  - [x] Load operational modules by parsed tree module, not filename stem
- [x] Schema mount fed from the operational datastore (shared-schema provisioned by the datastore; inline only when operational data says so)
  - [x] Propagate shared-context creation failures (currently `createSharedMountContexts()` always succeeds; ext-data callback errors swallowed, libyang result cast to void)
  - [x] Inline ext-data fallback deleted 2026-12-31: absent schema-mount operational data is a hard parse failure, provisioning replaces it
- [x] Full context upgrade with data migration (deferred to between RPCs, happy path)
  - [x] Make migration failure-safe: currently all trees/contexts are dropped before reparse succeeds, losing in-memory state and the pending record; retain/retry and reconcile after migration; do not starve confirmed-commit expiry in that tick; fix stale "not ported yet" comment
  - [x] `hasMountedData()` must also inspect startup (currently running/candidate only, string path matching)
  - [x] `loadStartup()` must not leave unapplied trees installed when reconcile fails
- [x] Auto-provision yang-library for new mount instances once a shared context exists (`vrf-root` only, ephemeral)
  - [x] Persist auto-provisioned yang-library for mounted instances (vrf/vsi/vv roots provisioned in callback copy, but never written back to operational datastore)
- [x] Dependency-ordered operational consolidation and loading
  - [x] `dependencyOrder()` ignores `include`s and silently keeps order on cycles
- [x] Full modinfo consolidation with data handles and permissions — **not done as claimed**: no permissions field/mechanism exists; per-module data handle never populated; `Dep`/`InvDep`/`Data` states never set; `collectDeps()` is single-level only; `dsDiff` and `notifyDiff` are identical; `collectDiff()` marks all modules changed; mounted-schema XPaths silently skipped in `collectXpath()`; `diffAt()` fails open on exception. Either implement properly or remove dead machinery (`secondaryDatastore`, `parentOnly`, unused `addAllModulesWithData()`/`collectEdit()`, dead `printConfig()`/`SchemaContext::yangDir()`)

## NETCONF
- [x] Server on libnetconf2 over a UNIX socket (no SSH/TLS transport served by stellerid)
- [x] get, get-config, get-data, edit-config, commit, discard, lock, unlock, copy-config
  - [x] copy-config: copy-to-running rejected; target lock/validation/NACM write check and operational module refresh are present, but copy still lacks plugin reconcile/notifications and fuller semantics/tests (especially candidate/startup implications)
  - [x] edit-config: only candidate accepted; `default-operation`/`test-option`/`continue-on-error` never read (implement or explicitly reject/document)
  - [x] `get-data` with unrecognised datastore name must error (currently falls through to merged view)
  - [x] kill-session/idle-timeout must clean up Datastore state synchronously (currently deferred to poll-term, and `sessionClosed()` does not release locks anyway)
- [x] edit-data (NMDA)
- [x] Subtree filtering
  - [x] Namespace-aware subtree matching or documented limitation (currently local node name only); XPath evaluation failure must not silently yield empty results
  - [x] RFC 5277 create-subscription deleted; RFC 8639 establish-subscription implemented
- [x] with-defaults handling (all four modes; `report-all-tagged` untested over the wire)
- [x] kill-session
- [x] session limits and idle timeouts
- [x] NACM protocol-operation (exec) enforcement (fail-closed)
- [x] NACM data-node read/write enforcement — remaining gaps: server/core enforcement boundary (Datastore C++ API path bypasses NACM), descendant-targeted deny rules miss parent-container deletes, plain-SCTP unauthenticated username feeds system-group subject resolution. (Fixed: read-filter/write-check fail closed on parse/eval errors; copy-config server-side NACM write check; create/update/delete op distinction.)
- [x] NACM notification filtering — verify end-to-end (live + replay delivery untested over the wire)
- [x] Built-in wheel administrator rule-list (explicit rules still win)
- [x] DTLS-over-SCTP transport inside libnetconf2 (mutual certs, optional PAM password auth; plain SCTP disabled in stellerid by policy)
- [x] Subscriptions: RFC 8639 establish/modify/delete-subscription, multiple per session, yang-push RFC 8641; stelleri-notifications.yang deleted
- [x] Fix stale `Server.hpp` "NETCONF server over SSH" comment

## Kernel and plugins
- [x] Interfaces plugin: flags, MTU, description, IPv4/IPv6 addresses via ioctl
  - [x] Revert kernel state when leaves are removed from config (capabilities/MTU still not fully reverted on removal; description/FIB/enabled/media default/reset handling exists, but media revert needs hardware/media-support validation).
  - [x] Clean up addresses and neighbors when an interface entry is removed from config (currently only removals for still-present interfaces)
  - [x] Destroy mounted clones (currently global-tree scan only)
  - [x] Clone types beyond VLAN: `bridge/tap/tun/lagg/gif/...` are bare creates with no member/parent config; support all FreeBSD clone/interface types, prefer ietf-interfaces/ietf-ip schema before stelleri augments, and configure type-specific members/parents (not just create)
  - [x] Add a stelleri-specific interface type identity/property (e.g. `stelleri-if-type`) to supplement `iana-if-type` for specialized/FreeBSD-only interface kinds; keep `ietf-interfaces:type` primary and validate mapping to FreeBSD clone drivers
  - [x] Audit stelleri interface augments vs bundled standard modules: interface binding migrated from local `stelleri:network-instance` to standard `ietf-network-instance:bind-ni-name`; routing-protocol `stelleri:network-instance`, media/capabilities, `managed`, and clone-type/vlan leaves have no bundled standard equivalent and stay local
  - [x] Honour or explicitly reject silently-ignored config: interface `type`, `link-up-down-trap-enable`, `ietf-ip` ipv4/ipv6 `enabled`/`forwarding`/`mtu`, IPv6 `dup-addr-detect-transmits`/`autoconf/*`; IPv4 `netmask` supported (converted to prefix-length). Still unsupported/rejected (no mapping applied): `link-up-down-trap-enable`, `ipv4/ipv6 enabled/forwarding`, `ipv6 dup-addr-detect-transmits`, `ipv6 autoconf/*` (need deliberate FreeBSD mappings; some are global/per-interface semantic mismatches). MTU now mapped from ietf-ip ipv4/ipv6 mtu (conflicts rejected); removal still not reverted.
  - [x] Media/capability name tables are finite (shared+ethernet media, 18 hardcoded caps); unsupported caps silently masked — error instead; leaf removal must revert
- [x] Routing plugin: static routes per FIB via PF_ROUTE
  - [x] Implement or reject-at-commit `next-hop-list` and `special-next-hop` (next-hop-list/reject/receive explicit; blackhole/unreachable/prohibit mapped to route flags)
  - [x] Check control-plane-protocol `type`/`enabled` (currently any type with `static-routes` is applied)
  - [x] Parse failures must fail the commit (currently bad destination-prefix silently skipped, bad gateway silently cleared, unknown `stelleri:network-instance` silently FIB 0 — inconsistent with InterfacesPlugin)
  - [x] IPv6 link-local gateway `sin6_scope_id`
  - [x] Per-FIB `RouteMonitor` (daemon currently opens FIB 0 only, so other-FIB route events never notify)
- [x] Firewall plugin: ietf-access-control-list to ipfw rules (subset encoder)
  - [x] Attachment points must carry `interface-id` into rules (currently discarded; ingress/egress ACL matches traffic on every interface — README "interface direction" claim overstates)
  - [x] Fix ACL statistics attribution (positional zip breaks under ingress+egress duplication; decode kernel rule words or account per direction); mounted/global ACE counters now aggregated across per-attachment rule copies; basic interface-stats populated from ACE counters (not true per-interface counters)
  - [x] Firewall ACL set-collision/ownership: two mounted ACLs in one instance collide on the shared in/out set names (currently rejected explicitly); changing `stelleri:firewall-set` now triggers via network-instances root
  - [x] Per-instance direction maps (currently global-by-name; mounted attachments arrive too late / cross-contaminate same-named ACLs across instances)
  - [x] `plans(running)` must not wedge all future commits on a legacy ACL missing `ipfw-set`
  - [x] Decide ignore-vs-reject for unsupported ACE fields/actions/operators (currently most match fields silently ignored; unsupported actions/operators fail). Partial: reject unsupported match containers `eth`/`icmp`/`mpls` explicitly.
- [x] Operational data: interface oper-status, index, MAC, speed and RFC 8343 statistics
  - [x] Missing state: `admin-status`, `last-change`, broadcast counters, address `origin`/`status`
  - [x] Unmanaged entries: consistent statistics set (no `discontinuity-time` today) and real `type` (currently guessed ethernet/loopback only)
  - [x] Mounted interfaces: basic operational fill under mount points added and mounted names excluded from unmanaged global duplicates (full stats/media/capabilities/state parity still missing)
- [x] Operational data: ipfw counters mapped to ACL statistics — global and mounted ACL ACE counters populated (aggregated per-attachment), but interface-stats still missing and attribution still positional (see Firewall above)
- [x] Operational data: kernel routes under ietf-routing RIBs (home-grown kernel-routes deleted)
- [x] Route changes via PF_ROUTE monitor + yang-push on ietf-routing RIB operational data (bespoke route-change notification deleted)
- [x] Create/destroy clone interfaces (epair, vlan, ...) from YANG (VLAN configured; other clone types bare — see Interfaces above)
- [x] Neighbor (ARP/NDP) configuration via netlink (global add/remove)
  - [x] Mounted-neighbor removals and cleanup on interface-entry removal (currently leaked permanent entries)
  - [x] Operational neighbor state: populate dynamic cache, `origin`, IPv6 `state`/`is-router` (`NeighborSocket::list()` currently dedupe-only; `NeighborEntry` lacks state fields)
  - [x] Strict IP/MAC parsing (bad entries silently skipped; MAC parser accepts trailing garbage)
- [x] Interface media and capabilities configuration (finite tables, silent masking — see Interfaces above)
- [x] Notification subtree filters for subscriptions
- [x] XPath filters on subscriptions (RFC 8639)
- [x] Notification replay (startTime/stopTime over a bounded log)
- [x] Split `yang/stelleri@2026-12-13.yang` into multiple focused YANG modules/files (keep augments/bindings organized by domain)
- [x] Schema-mount support for vrf-root / vsi-root / vv-root (inline and shared-schema) — core registers all three; plugins now traverse vrf-root/vsi-root/vv-root mount points, but full vsi-root/vv-root semantics/validation are still not implemented end-to-end
- [x] Schema-mount shared-schema mount points from operational data
- [x] LLDP plugin: openconfig-lldp global and per-interface config to lldpd (subset of leaves)
  - [x] Remaining leaves implement-or-reject-explicitly: `chassis-id`, `chassis-id-type`, `management-interface`, `suppress-tlv-advertisement`, per-interface `port-description`, `custom-tlv-names`, global `custom-tlvs`; wire `advertiseManagement` from YANG (kernel-wired, plugin hard-defaults `true`, never reported); document/test timer clamping; deleting whole `/lldp` subtree currently re-applies defaults instead of pausing
- [x] Operational data: LLDP neighbors under /lldp/interfaces/interface/neighbors (basic lldpctl neighbor read + plugin population added for id/port/chassis/system/descr/ttl/age; still missing management/capabilities mapping, fuller test coverage, and richer client-side port data)
- [x] ipfw NAT and dummynet mapping (YANG design first — stelleri augment vs ACL actions — then `IpfwRule` fields, `O_NAT`/`O_PIPE`/`O_QUEUE` encoder support in `src/kernel/Ipfw.*`, `FirewallPlugin` wiring, unit + privileged tests; currently zero support, and encoder-only `Count` action is never emitted by the plugin)
- [x] ACL ingress/egress attachment points carry `interface-id` into ipfw rules (direction still supported; see Firewall above for remaining stats/ownership gaps)
- [x] Apply ACLs mounted below vrf-root (inherits stelleri:firewall-set from the network instance; trigger/statistics gaps above)
- [x] Honour network-instance `enabled` (currently ignored: disabled instance still supplies FIB/`firewall-set`) and range-check `stelleri:fib` `uint32`→`int` casts
- [x] Resolve orphan kernel APIs: `Interface::getFib()`, `linkLocalAddresses()`, `IpfwSocket::deleteAll()`, plugin emission of `O_COUNT`, shrike use of `client::advertiseInstance()`

## Transports, daemon and packaging
- [x] Make SCTP/DTLS proper YANG endpoint transports (currently `nc_server_add_sctp_listener` bind-registry bypass in `3rdparty/libnetconf2/src/session_server_sctp.c`, bypassing the YANG endpoint choice)
- [x] Resolve SSH-never build coupling: SCTP/DTLS sources are inside libnetconf2 `ENABLE_SSH_TLS` guard; either decouple SCTP from `ENABLE_SSH_TLS` in the patch series or explicitly keep the build flag with SSH/TLS endpoints never configured and document that. Remove/replace incriminating docs (installed `etc/stellerid.service` claims SSH port 830)
- [x] Decide and implement startup contract: UNIX socket always required vs SCTP-only operation (currently `NetconfServer::start()` hard-fails without UNIX despite `NetconfOptions` contract, making `--no-unix-socket --sctp ...` unstartable)
- [x] Daemon: pre-validate DTLS cert/key/CA paths; fix `stop()` not resetting `m_networkListenersBound`/`m_dtlsParamsSet` (restarted server object never re-binds); fix `--wait-online` falling back to the default socket path under `--no-unix-socket`; startup log prints configured SCTP values before any bind attempt
- [x] Packaging: de-hardcode `/usr/local/sbin/{lldpd,lldpcli}` paths where appropriate; keep service/unit/PAM install paths consistent with actual packaged locations
- [x] stellerid, CLI flags and graceful shutdown
- [x] Fix stale build comments: top-level CMake warns that kernel/plugin functionality depends on FreeBSD APIs but still builds kernel/plugins targets unconditionally; document `release`/`asan` presets
- [x] Go through our code and remove `(void)` casts for unused values; use explicit unused annotations instead (vendored 3rdparty excluded)

## Daemon and ops
- [x] stellerid, CLI flags and graceful shutdown
- [x] README, TODO, AGENTS.md
- [x] Example YANG payloads under examples/ — deleted (XML payload examples removed by decision; do not re-add XML examples)

## Client library / bindings
- [x] Expose `discard()` in the shrike Python client wrapper (C++ client `Netconf.hpp` and CPython binding already support it)
- [x] Add `remove` support to `InterfaceEdit`/`apply_interface_edit()` + binding + shrike wrapper (LLDP edits already supported remove)
- [x] `apply_interface_edit()`/`apply_lldp_edit()` failures discard the server-side candidate (best-effort) to avoid leaving it dirty
- [x] Add structured edit support beyond `InterfaceEdit`/`LldpEdit`/`NeighborEdit`/`AclEdit`/`AddressEdit`/`StaticRouteEdit`/`NetworkInstanceEdit` (typed helpers or safe generic data-node edit path; no XML assembly): interface edits now cover media/capabilities, `bind-ni-name` binding/`managed`, and clone/VLAN (`type`/`clone-type`/`parent-interface`/`vlan-id` with vlan validation); addresses, neighbors, ACLs/firewall, static routes, network-instances fib/firewall-set/root-type also covered. Empty vrf-root creation is provisioned server-side (schema-mount operational data, below); client MTU fixed to ietf-ip ipv4/mtu.
- [x] Client `runningConfig()` dropped all but the first top-level tree (libyang-cpp `childrenDfs()` stops before following top-level siblings); iterate siblings explicitly (server merged view/NMDA were correct)
- [x] Expose new edit operations through CPython bindings and the shrike client wrapper; add structured reads for ACL/firewall, neighbors, LLDP neighbors
- [x] Remove hand-written XML payload strings from existing tests (`tests/netconf/*E2ETest.cpp`, privileged plugin tests) and replace with libyang data-node construction / structured client edits, per AGENTS.md "no XML strings at all" (new code/tests must not add XML strings; `examples/*.xml` payload files deleted by decision)

## CLI (shrike)
- [x] Modes, completion, help topics and examples; no shell-out for unknown commands (in config modes unknown lines are silently recorded — see below)
- [x] Commit of interface settings (description, enabled, mtu) (implemented; untested at shrike layer)
- [x] LLDP discovery (`show instances`) and configuration (`protocols lldp`, Junos `set`/`delete`)
- [x] Dialect switch (interactive, client-side): `shrike/settings` command category (e.g. `shrike settings dialect cisco|junos|frr|all`); show active dialect (`show version` / `shrike settings`); filter parse/completion/help/examples by dialect (default `all` for compat). No dialect concept exists today — filtering is mode-only
- [x] Tag existing commands by dialect (cisco/junos/frr/common); common commands visible in all dialects
- [x] Commit/rollback cleanup: support interface-setting deletes at commit (currently Junos `delete interfaces...` records then rejected with `cannot commit delete of ...`); Cisco/FRR `no ...`/`shutdown` forms; rollback must call server `discard()`; make partial-commit semantics atomic or honestly reported (earlier ops commit, later ops rejected today)
- [x] Validate at record time: booleans (`yes`/`1` silently mean false), numerics (`int(value)` crash currently uncaught), bare `description` silently becoming a delete; hierarchical `configure_line()` falling back to recording any key then failing late at commit
- [x] Make `config-router` real (currently mode switch only, no context/parameters/commands) and replace the `show ip` hint stub with real output/aliases
- [x] Broader Cisco/Junos/FRR coverage: static routing config, ACLs/firewall config, network-instance config, interface addresses/neighbors/clone/media/capabilities/binding/managed
- [x] Show coverage for ACLs/firewall, neighbors, LLDP neighbors; align dialect-specific show aliases

## Testing
- [x] Fix privileged tests on VM (10.25.1.3, FreeBSD 16.0-CURRENT, net.fibs=16, ipfw loaded, firewall not enabled): make nonzero-FIB route tests self-contained with a FIB-bound epair; all privileged tests pass- [x] Datastore unit tests
- [x] ipfw encoder unit tests (implemented subset only)
- [x] Interface read-only tests
- [x] Network-instance FIB mapping test
- [x] Opt-in privileged kernel tests
- [x] NETCONF end-to-end test harness (in-process, UNIX socket)
- [x] Core gaps: lock release on session close; `copyConfig` + `validate` RPC (zero tests); `editData` atomicity/validation; edit ops `create`/`replace`/`remove` + missing-parent (server `applyEditNode` now deletes the list entry when a key leaf is targeted; covered by a datastore unit test); rollback-on-error preserving prior candidate edits; migration failure path; `vsi-root`/`vv-root` inline+shared (only `vrf-root` tested); `loadStartup`/`loadOperational` malformed/empty/reconcile-failure paths; SchemaContext exact module list; ModInfo state marking/transitive deps; confirmed-commit edges (wrong persist-id, other-session cancel, persist-write failure, plugin rollback failure, multi-plugin ordering); daemon-loop `tick()` expiry end-to-end
- [x] NACM wire tests: exec/read/write/notification enforcement over NETCONF (currently evaluator unit tests only; `subjectForUser()`/system groups untested; fail-closed paths and copy-config bypass untested)
- [x] Notification delivery tests: live + replayed delivery to a real subscriber, config-change delivery, NACM notification filtering (currently subscribe/reject and log-level only)
- [x] Kernel/plugin unit gaps: `FirewallPlugin` (no unit file; plans/encodeAce anonymous-namespace — needs refactor for testability), `RoutingPlugin::desiredRoutes` offline (next-hop-list/special, NI-leaf FIB, v6, unknown-NI), kernel `Neighbor` (no test file), kernel `Lldpd` (no test of any kind; fake control socket), `Ipfw` encoder (`O_REJECT`/`O_COUNT`, v6 ports, set-boundary), `Interface` apply paths (needs kernel fake/mocking), LLDP plugin `patternAllows`/`provideOperational`/clamps
- [x] Client/bindings gaps: `routes()`, `networkInstances()`, `lldpState()`, `runningConfig()`, `applyInterfaceEdits()` (no tests); no CPython bindings tests; daemon flag parsing (`--sctp` incl. `[IPv6]:PORT`, `--wait-online`, deferred bind) untested
- [x] Shrike gaps: interface commit path itself untested; commit rejection paths; most `translate_set` branches; `config-router`; most `show` handlers; `client.py` wrappers and SCTP/DTLS env selection; `main.py`/`completion.py`/`output.py`; dialect filtering/switching, delete forms, routing/ACL translation.
- [x] Wire shrike Python tests into CTest (manual-only before)
- [x] SCTP/DTLS test placement under the UNIX-only constraint: `SctpE2ETest` is in the default suite and self-skips without the kernel module (ports now chosen dynamically to avoid stale-listener conflicts); PAM case still hardcodes service `login` and lacks a correct-password success case; move to opt-in or keep explicitly-skipped with documented status
- [x] Privileged tests for new/changed kernel paths: LLDP neighbors, ipfw NAT/dummynet, v6 routes, egress/both-direction ACLs + statistics, firewall-set-only change trigger, mounted-neighbor removal

## Documentation drift (fix alongside the items above)
- [x] README: schema-mount `vrf-root` status contradiction (status table "not yet" vs body "both root styles work" vs TODO/code — accurate statement: `vrf-root` works in plugins, `vsi`/`vv` do not); flags list incomplete (`--sctp/--sctp-dtls/--dtls-*/--sctp-pam/--wait-online/--wait-timeout` undocumented); transports ("no network listener" security note false when `--sctp` used; status table omits SCTP/DTLS); architecture/plugin-mapping omit LLDP plugin + LLDP control socket + neighbor row; operational-data row omits LLDP/media-state/capability-state/YangLibrary; shrike status understates LLDP configuration + Junos set/delete + SCTP env transports; sessions/subscriptions live in `src/netconf/`, not `src/core/`; build requirements omit libssh/libcurl/OpenSSL runtime deps and system GTest/Python exceptions; ACL `ipfw-set` "mandatory" overbroad (instance `firewall-set` fallback exists); attachment-points paragraph overclaims per-interface binding
- [x] AGENTS.md: stale "schema-mount cases (`vrf-root`, ...) are not supported yet" (self-contradicts later sections); stale "`loadStartup()` ensures loopback baseline as data nodes" (loopback is kernel-only via `InterfacesPlugin::ensureLoopback()`, `loadStartup()` reconciles); stale "inline fallback only for schema-only tests" (production empty-operational path uses it); stale "`getOperational` remains for tests and schema mount internals" (no `src/` caller); record SSH-never decision and SCTP endpoint status
- [x] Schema-mount sysrepo-faithful provisioning 2026-12-31 (tests written/reviewed, NOT run): inline ext-data fallback deleted (absent schema-mount operational data = hard parse failure); datastore provisions schema-mounts (shared-schema, parent-reference, namespace) + per-instance yang-library before startup parse, identical content-id (module-set hash, real module locations, ietf/iana canonical search-dir order); schema-mounts file loads first, shared contexts created, instance files parse under OperationalScope; provisionMissingInstance copies/generates yang-library into new instances and persists it; test helpers build mounted edits under OperationalScope; stelleri network-instance module reduced to stelleri-fib (fib leaf only), local root-type case deleted, instances use ietf vrf-root/vsi-root/vv-root
- [x] `etc/stellerid.service` SSH/830 description; `cmake/Dependencies.cmake` and `cmake/Lldpd.cmake` stale comments (see Transports/build)

## 2026-12-27 additions
- [x] Delete `yang/stelleri-notifications@2026-12-13.yang` and all RFC 5277 create-subscription support; implement RFC 8639 ietf-subscribed-notifications + RFC 8641 ietf-yang-push server and client (shrike/Python included); bundle IETF modules
- [x] Audit `yang/stelleri@2026-12-13.yang` against IETF/IANA/OpenConfig and split into stelleri-if-type/-interfaces/-routing/-network-instance/-ipfw; delete monolith, no remnants
- [x] Delete home-grown route-change notification and kernel-routes container; use ietf-routing RIBs + ietf-network-instance + yang-push
- [x] stelleri-sctp-server YANG (mirrors ietf-tcp-server, augments ietf-netconf-server, DTLS only); wire server config through it
- [x] Fix libnetconf2 SCTP/DTLS delta bugs (cert-username binding, PAM protocol, BIO/handshake, lifecycle, multihoming); delete plain SCTP everywhere (server, client, delta, flags, YANG, tests, docs) — DTLS-over-SCTP only
- [x] Update ietf-inet-types/ietf-yang-types to RFC 9911 revisions 2025-12-22
- [x] ietf-ethertypes evaluated: already bundled (RFC 8519), used via ietf-packet-fields; no raw ethertypes in code
- [x] ACL eth match (match-on-eth): features advertised (match-on-eth/eth/mixed-eth-ipv4/mixed-eth-ipv6/mixed-eth-ipv4-ipv6 in SchemaContext and the client preload), ipfw layer-2 encoder (O_LAYER2/O_MACADDR2/O_MAC_TYPE), eth/mixed ACL types, tests; layer-2 rules need net.link.ether.ipfw=1 (or a bridge) on the host, stellerid does not set that sysctl
- [x] Hardware inventory via ietf-hardware + iana-hardware (RFC 8348; not deprecated ietf-hardware-state): kernel/Hardware (libdevinfo + hw.* sysctls), HardwarePlugin registered in stellerid, schema context loads/implements both modules, no features advertised (entity-mib/hardware-state/hardware-sensor stay out), alias/asset-id/uri are stored configuration only, manufacturer/model/serial/revision not populated (devinfo/hw.* do not report them), tests
- [x] ietf-l3-unicast-topology-state / ietf-network-topology evaluated and not added: multi-node controller topology, stelleri is single-device, L3 state is ietf-routing RIBs; -state modules are pre-NMDA mirrors
- [x] ietf-vpn-common (RFC 9181) evaluated and not added: no home-grown VPN/VRF typedefs or identities exist; network instances are RFC 8529 + FIB, no VPN service model
- [x] Broadcast interface counters investigated, leaves absent: no generic FreeBSD source exists — struct if_data, ifmibdata/ifmib_iso_8802_3, ift_counter (12 IFCOUNTER_* values) and netlink rtnl_link_stats64 all stop at total/multicast, and ifi_imcasts/ifi_omcasts already include broadcast (ether_input ETHER_IS_MULTICAST, if_handoff M_BCAST|M_MCAST), so broadcast cannot be split out or derived; driver-specific dev.<driver>.<unit> MAC counters have inconsistent names/widths/reset semantics and clone/virtual interfaces have none, so in/out-broadcast-pkts stay absent rather than fabricated or populated for a few drivers only (evidence comment in InterfacesPlugin fill, unicast = total minus multicast)
- [x] True atomic shrike commit across domains: batched multi-domain edit-forest API (client EditBatch/applyEditBatch, one edit-config + one commit), shrike plans recorded operations into one batch before applying anything
- [x] Client subtree (anydata) subscription filters: SubtreeFilterNode trees built as data nodes (stream/datastore), bindings + shrike, alongside xpath/named filters
- [x] ietf-system (RFC 7317) implemented: SystemPlugin + kernel/System (hostname via sethostname, timezone-name via /etc/localtime+/var/db/zoneinfo, dns-resolver via unbound control socket, ntp server/peer/pool via chronyd command socket, gps via gpsd control socket, system-state platform/clock, set-current-datetime RPC with ntp-active refusal); authentication/local-users/radius features not advertised (no password-database management), ntp-udp-port/dns-udp-tcp-port not advertised, timezone-utc-offset and ntp/enabled=false rejected at commit, system-restart/shutdown requested from sparverius over its IPC socket, refused when none is configured (PID 1 owns shutdown sequencing; see docs/sparverius-ipc.md)
- [x] Client/shrike structured ietf-system edit + show helpers (hostname/timezone/DNS/NTP, system-state): client SystemEdit/systemConfig/systemState, bindings, shrike system_config/system_state and show system/system-state
- [x] Retroactive IETF/IANA catalog sweep 2026-12-27 (YangModels/yang standard/ietf/RFC + standard/iana listings; 242 IETF + 22 IANA distinct modules): no other clear missed replacement found; candidates if/when the domain grows, check before inventing — ietf-ntp (full NTP, past ietf-system client list), ietf-acl-enh + iana-icmpv4-types/iana-icmpv6-types/iana-ipv6-ext-types (ACL defined-sets/icmp sets/tcp-flags/rate-limit; with the eth-match item above), ietf-nat (CGN-scale NAT, does not model ipfw nat instance alias/action), ietf-dhcpv6-client (superseded: DHCP/RA removed from scope, do not add — see unchecked item below), ietf-vrrp (FreeBSD carp is not VRRP), routing-protocol modules (ietf-ospf/isis/rip/babel/pim/igmp-mld/bfd/routing-policy/rib-extension/key-chain; static-only today, no ietf-bgp in RFC catalog), ietf-alarms, ietf-syslog, ietf-factory-default, ietf-logical-network-element (schema-mount alternative already not taken), ietf-system-datastore + ietf-immutable-annotation (system datastore identity), ietf-adaptive-subscription (yang-push extension), ietf-tcp (TCP state; SCTP has no RFC module, stelleri-sctp-server stays), ietf-udp-client/ietf-udp-server groupings, bundled iana-if-type refreshed to 2026-10-23 and iana-routing-types to 2025-09-03 (latest iana-if-type still has no epair/tap/tun/gif identity, stelleri-if-type stands); the candidates above remain future checks if/when the domain grows
- [ ] STOPPED 2026-12-27 (Paige): wireless-remainder and mounted-ACL/VNET workers cancelled incomplete; any local edits in those areas are unpushed/unverified, do not trust. Pushed this pass: subtree-only builds, DTLS accept-dispatch, interface/netgraph/chrony/gpsd/shrike show gps/dns/ntp. Tests written/reviewed NOT run.
- [ ] Tests written/reviewed 2026-12-27 were NOT run (Paige: other model runs them); first FreeBSD build/run may surface compile errors in unverified libyang/libnetconf2/FreeBSD-header assumptions noted in commit messages
- [x] ietf-system (RFC 7317) implemented: hostname/timezone/DNS/NTP config, platform/clock state, set-current-datetime; authentication/radius features not advertised (master.passwd writing not safe), restart/shutdown via sparverius IPC (not PID 1)
- [x] AGENTS.md hard rule: research all IETF/IANA YANG before inventing/augmenting; retroactive catalog sweep done (242 IETF + 22 IANA modules)
- [x] Wireless station support: stelleri-wireless augment (no IETF/IEEE/OpenConfig station model exists; openconfig-wifi-types bundled), net80211 ioctls + wpa_supplicant control socket, plugin/client/shrike/tests
- [x] Vendor hostap/chrony/unbound/gpsd as subtrees: done by Paige 2026-12-27 (main c6a20c82); cmake/{WpaSupplicant,Chrony,Unbound,Gpsd}.cmake build subtree-only, tarball paths removed, missing/incomplete subtree is configure error; docs/subtree-import.* deleted. First FreeBSD configure/build with STELLERI_BUILD_* ON unverified (gpsd scons target path inferred)

- [x] Wireless gaps: per-instance mounted radio list (conflicting duplicates fail), regdomain/country SET via lib80211 regdata, tx-power-max + pending config-pending state, keystore asymmetric/private-key + truststore CA refs, non-UTF8 SSID via ssid-octets, hostapd runtime DISABLE+SET+ENABLE from static bootstrap (RELOAD never used) + unit template, scan RPC bounded scan-window wait (CTRL-EVENT-SCAN-RESULTS/poll, timeout input, full output leaves) behind shrike show wifi ap-scan
- [x] Wireless completion: multi-BSS (several hostap VAPs on one parent, one hostapd each), hostap FT/FILS/DPP + EAP-server certs + ht/vht_capab modeled, net80211 location/ecm in radio YANG, wpa_supplicant/hostapd static bootstrap + runtime SET only (SET blob hexdump for EAP credentials; no SET_BLOB command exists), wlan long tail wired (below)
- [ ] Wireless remaining: no-unset stale fields (removing a long-tail/country/radio leaf stops managing it; the kernel/daemon value stays until VAP re-clone, daemon restart, or explicit set — most net80211 ioctls have no unset), hostapd EAP-server PEM files (hostapd has no blobs; resolved PEM materialized 0600 under /var/run/stelleri and named by SET fields; stale files on credential removal/rotation unverified), per-VAP wpa_supplicant/hostapd units are wlan0 templates only (interface substitution/instantiation is operator/service-manager side; stellerid/sparverius generate no per-VAP units), ioctl scan completion is cache-change polling (no scan-done ioctl), mounted wireless traversal untested, tx/roam fh/auto rows have no YANG enum and are skipped in state
- [x] Client complete configuration commands: every config leaf reachable (typed + generic yang leaf edits), all NETCONF ops client/bindings/shrike, candidate/commit workflow
- [x] shrike show interfaces type-specific tables (ethernet/wireless/loopback/vlan/bridge/lagg/tunnel) alongside general + single-interface
- [x] Server delete-config RPC: Datastore::deleteConfig + server handler (startup/candidate deletable, running/operational/URL refused, NACM default-deny-all exec check, target lock honored), client/bindings/shrike delete_config
- [x] sparverius IPC for restart/shutdown, stelleri side: docs/sparverius-ipc.md specifies the protocol, client helpers (system_restart/system_shutdown) and server/SystemPlugin request restart/shutdown over the sparverius UNIX socket (--sparverius-socket/--no-sparverius-socket), refused plainly when no socket is configured; the sparverius (PID 1) side is specified there and still has to be implemented in sparverius
- [x] Interface creation, all clone types with type-specific parameters: kernel/plugin/client/shrike create for vlan/bridge/lagg/lo/epair/tap/tun/gif/gre/vxlan/geneve/wg/stf/ovpn/me/disc/enc/pflog/pfsync/faith (stelleri-if-type identities where iana-if-type has none, sixToFour for stf) plus wlan VAPs via stelleri-wireless parent-device/mode; parameters modeled/applied for vlan (parent/tag/protocol/pcp), bridge (params, members with per-member flags/cost/priority/pvid/tagged VLANs, static addresses), lagg (protocol, create-time lagg-type, hash/options), gif/gre (tunnel endpoints, grekey/protocol/checksum/sequence, gif flags), vxlan (vni/local/remote/group/ports/timeout/maxaddr/dev/ttl/learn/ftable), carp vhids on an existing interface, pfsync (sync-device/sync-peer/max-updates/defer), generic flags/metric/ether-address/groups/tunnel-fib/pcp and ND6 flags; shrike `create interface <name> <clone-type> [param value]...`
- [x] Interface gaps: carp peer/peer6/version/VRRP via netlink + SIOCGVH fallback, ppp/sppp/pppoe explicit rejection pointing at netgraph+daemon (no cloner), wg keys/peers via SIOCGWG/SIOCSWG nvlist, ovpn ifmode + stats (peers/keys daemon-owned), pfsync IPv6 syncpeer/version via nvlist, IFCAP2 via SIOCG/SIOCSIFCAPNV, maclabel, rename-from, rejected leaves accepted where genuinely satisfied else explicit, media/capability tables extended; libnv+lib80211 linked
- [ ] Interface remaining: wg-state binary key path predicate untested, carp no-vhid kernel reply unverified, maclabel empty-clear unverified, renamed interfaces driver-gated state containers key off name prefix, ietf-ip forwarding/enabled operational leaves unpopulated (no per-interface source), PPP session modeled/pushed (STELLERI-PPP/1) but the bypass daemon is not in this repo (below)
- [x] Wireless parent radio model: /stelleri-wireless:wireless/radio list (parent devices from net.wlan.devices plus parents live VAPs report; driver/bands/channels/capabilities state, country/regdomain/tx-power-max config), VAP parent-device leafref to it, VAP cloning station/adhoc/ibss/mesh/monitor/hostap/wds with mode fixed at clone time, scan/WPS/DPP RPCs, EAP incl. SIM/AKA/FAST, FT/FILS AKMs, roaming/bgscan and power-save knobs, keystore symmetric secret refs
- [x] Netgraph through datastore/plugin/client/shrike: stelleri-netgraph yang (managed/unmanaged nodes, hook connections, operational kernel graph + type list), kernel Netgraph control-socket wrapper, NetgraphPlugin reconcile on commit, client NetgraphEdit/netgraphState + bindings, shrike netgraph node/connection config and show netgraph; standard mapping per node type recorded in the module description (ether/eiface/iface/vlan interface side is ietf-interfaces/ietf-ip, bridge is not ieee802-dot1q-bridge, pppoe has no standard module, ksocket tunnel interface is ietf-interfaces, one2many is fan-out/multiplexing NOT link aggregation and no LAG model is used for it, socket/bpf/tee/echo local only)
- [x] Netgraph gaps: typed params added eiface/ppp/pptpgre/l2tp/cisco/etf/hub/echo/frame_relay/hole/atm(state), PPP multilink data-plane (no ietf-ppp/OpenConfig PPP exists, checked), schema-mounted netgraph traversal (duplicate names/endpoints across roots are commit errors)
- [x] Netgraph PPP session: ppp/session leaves (role/auth/LCP/IPCP/IPV6CP/CCP/multilink bounds) modeled, pushed to the bypass daemon over its UNIX socket (STELLERI-PPP/1 UPSERT/DELETE/STATUS), daemon-reachable state; stelleri does not negotiate PPP
- [ ] PPP bypass daemon not in repo: nothing here owns the ng_ppp bypass hook or runs LCP/auth/IPCP/IPV6CP/CCP/multilink negotiation; a session commit with no daemon answering fails plainly. The daemon (socket creation root-only, peer-credential check, NGM_PPP_SET_CONFIG on completion) still has to be written/adopted outside stelleri
- [ ] Netgraph remaining: ATM CPCS/VCC/stats unmodeled, hole/ETF/eiface/L2TP-seq/PPP-MP partial state, PPTP/L2TP session removal + hub persistent unset + ETF filter delete have no live kernel delete, ether multicast write-only (no kernel list), generic-only node types listed in yang/README.md, FreeBSD 16 header names unverified by compile
- [x] VNET/epair: stelleri-vnet yang, kernel Jail wrapper (jail_get parameter reads, SIOCSIFVNET loan / SIOCSIFRVNET reclaim), VnetPlugin registered last, client VnetEdit/vnetJails/epairPairs + bindings, shrike vnet jail/epair config and show vnet/epair; binds to an existing vnet=new jail by name only, epair pairs owned by stelleri, jail-state/pair-state operational data
- [x] Jail/VM/ZFS modeling decided and implemented stelleri-side: stelleri-jail/stelleri-vm/stelleri-zfs YANG (no RFC model exists, checked 2026-12-27), JailPlugin/VmPlugin/ZfsPlugin over sparverius IPC SPARVERIUS/2 (docs/sparverius-ipc.md), client/shrike/show; sparverius owns supervision, stelleri owns configuration/networking
- [ ] sparverius SPARVERIUS/2 side not implemented: the PID 1 listener, jail prison create/remove (jail_set), exec-start/stop, mounts/rctl, bhyve instance/process, ZFS pool/dataset/snapshot lifecycle via libzfs, dependency ordering, restart policies and honest status reporting are specified in docs/sparverius-ipc.md and still have to be implemented in sparverius (SPARVERIUS/1 restart/shutdown side likewise). Until then lifecycle commits fail plainly (ERR unsupported / absent-socket refusal), state reports supervisor=unavailable, nothing is emulated locally
- [x] VNET mounted tree: per-jail vnet-root schema-mount applied in a forked jail_attach worker (interface enabled/MTU, addresses, static routes), after jail creation and interface loan
- [ ] Mounted ACL rejection: ACLs (and other routing protocols, bridge/lagg/vlan/wireless containers, neighbor entries, next-hop lists) inside a jail vnet-root tree are rejected at commit naming the node, not applied in-jail; per-jail mounted firewall remains unimplemented rather than applied to the host stack
- [ ] VNET gaps remaining: a loaned interface must have no managed ietf-interfaces entry, reclaim configures host-side from the next commit on, mounted-tree worker behavior unverified on a live jail (tests not run)
- [x] Client NETCONF-only audit: shrike, CPython bindings and src/client/ speak NETCONF only, with the single LLDP discovery exception restored and stated in AGENTS.md (src/client/Lldp.cpp discoverInstances() queries the local lldpd via lldpctl, shrike `show instances`; advertising is LLDP configuration over NETCONF); no ioctls/kernel sockets/PF_ROUTE/sysctls//dev nodes in the client, client library does not link the kernel wrappers
- [x] tunnelfib as bind-tunnel-ni-name: leafref to network-instance replacing numeric tunnel-fib leaf, plugin resolves NI to FIB and applies SIOCSTUNFIB, operational readback, shrike/client exposure; no standard tunnel/FIB binding model exists (checked ietf-interfaces tunnel/ietf-network-instance/openconfig, recorded in yang/README.md)
- [x] ifconfig(8) completeness audit (FreeBSD 16 man page as checklist): every interface option per type audited against YANG/plugin/shrike, missing options implemented standard-leaf-first else augment; remaining gaps are the interface creation/parameter gaps item above
- [x] Wiring gaps found 2026-12-27, fixed: wireless-scan/WPS/DPP RPC dispatch in Server.cpp (nacm:default-deny-all annotated in stelleri-wireless and enforced); ietf-keystore/ietf-truststore/ietf-crypto-types registered in SchemaContext with central-keystore/truststore + cleartext features, DTLS endpoint certs resolve through keystore/truststore (src/netconf/Keystore.*), client/shrike keystore+truststore commands with masked secrets; net.link.ether.ipfw enabled by FirewallPlugin when L2 ACL rules present, restored only if stelleri turned it on (ownership in-memory only: daemon restart leaves it on); client/shrike ACL eth fields; ipfw port instructions host-order (htons bug fixed, decode round-trip test); commitNacmRule implemented in NetconfE2ETest
- [x] ifconfig(8) remainder: flush actions not needed (Paige, removed), AP scan as shrike show wifi ap-scan (brief scan window, AP table, cached show wlan ap aliases; Cisco/Junos/MikroTik forms researched), carp/pfsync nvlist+netlink fields, IFCAP2, maclabel, rename done in interface gaps above
- [x] ifconfig(8) wlan long tail wired: long-tail container parsed to WlanLongTailConfig, validated before VAP clone, applied via net80211 ioctls after VAP creation (before wpa/hostapd runtime SET), state filled via readWlanLongTail, client WirelessEdit longTail/longTailLists/removeLongTailFields + bindings, shrike config/show forms, tests written (not run); tdma/ahdemo added to vap-mode (tdma = IEEE80211_M_AHDEMO + IEEE80211_CLONE_TDMA clone flag, no separate capability bit)
- [x] Keystore secret NACM annotations enforced: NacmEvaluator reads nacm:default-deny-all/write from schema node+ancestors, annotation denies when no rule matches (overrides defaults and wheel), explicit permit rule allows; covers read-filter/write-check/delete-config/copy-config/yang-push. No-NACM-configured case ignores annotations (provisioning before NACM exists) — stated decision
- [x] DTLS endpoint gaps: single removed listener unbind (nc_server_remove_sctp_listener delta API, reconcile desired vs bound), validateDtlsEndpoints on commit/validate/copy-config naming endpoint+fix, bootstrap migration warning + bind inheritance, client preload tls-common/tls-server/netconf-server features + shrike server-identity both leaves
- [ ] DTLS remaining: accept-dispatch fixed (per-endpoint snapshot params, legacy global workaround removed, test written not run); async accept deliberately not done (monolithic nc_accept, bounded stall, rationale in docs/libnetconf2-sctp-delta.md); unbind path + per-endpoint accept runtime-unverified

- [x] No daemon config-file management (Paige): resolv.conf/ntp.conf writing deleted; NTP via chronyd command socket, DNS via unbound control socket, GPS via gpsd socket (stelleri-system augment, ietf-geo-location grouping-only checked), lldpd/wpa_supplicant control sockets; timezone /etc/localtime kept (no daemon/socket exists, tzsetup mechanism)
- [x] Units/bootstrap dedupe: canonical cmake/units/{lldpd,chronyd,unbound,gpsd,wpa-supplicant,hostapd}.service.in + cmake/bootstrap/{lldpd,chrony,unbound,wpa-supplicant,hostapd}-bootstrap.conf.in (gpsd has no bootstrap config), one install rule each, superseded top-level cmake units/bootstraps and etc/lldpd.service deleted, chrony/unbound Runtime/StateDirectory preserved in the kept units
- [x] gpsd reconcile: gpsdListDevices (?devices pool list) + ACK/ERROR reply parsing in kernel/System, plugin ACK translation removed, desired-vs-pool reconcile (restarted gpsd re-adds configured devices, foreign pool entries removed, masked ntrip:// pool names matched to configured credentialed names, removal by configured name)
- [ ] Daemon bootstrap remaining: unbound static bootstrap is accepted/settled mechanism (installed once, never generated); dns search/timeout/attempts rejected; chrony pool/iburst knowledge per-run only (no readback); gpsd poll deadline fixed; shrike show gps/dns/ntp added

- [ ] No DHCP/RA/Kea/rtadvd/BIND: removed from scope (Paige), do not add. No DHCP client/server, no router-advertisement daemon, no Kea/rtadvd/BIND vendoring or management; DNS is unbound forwarding only
- [x] shrike unified grammar (Paige): dialect machinery removed (--dialect/SHRIKE_DIALECT/settings dialect gone), best of Cisco/Junos/VyOS/vtysh + own forms, all other spellings kept (199->198 commands); shell.py split 5509->298 lines into modules by area, registry order preserved
- [x] route(8) fib algo modeled: per-FIBxfamily lookup-algorithm on system RIBs (kernel selects by caller process FIB via FibScope; algo_fixed is per-family VNET, no return to automatic, pinning current algo is kernel no-op — documented in YANG), available/current state, dxr included; net.route.multipath per-VNET modeled; shrike show routing / routing multipath / rib lookup-algorithm. No standard model covers either (checked RFC 8349/9403/8529, OpenConfig)

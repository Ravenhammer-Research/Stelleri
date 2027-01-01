# Sparverius IPC: system restart/shutdown requests

Status: client implemented in stelleri; the sparverius (PID 1) side
is specified here and still has to be implemented there. No
sparverius IPC protocol existed in this repository before this
document (searched 2026-12-27: the only sparverius references were
service units, `--wait-online`, and comments saying to wire these
RPCs up "when it grows an IPC").

## Why

`ietf-system:system-restart` and `ietf-system:system-shutdown`
(RFC 7317) ask for the whole system to restart or shut down
immediately, with an rpc-reply sent before it happens. stellerid is
not PID 1: it must not call `reboot(2)`, run a shutdown command, or
otherwise bypass the service manager's sequencing (stopping
services in order, syncing, unmounting). So stellerid only
*requests* the action from sparverius, and sparverius owns
everything after acceptance. There is no shell/exec anywhere in
this path.

## Transport

- UNIX stream socket, default `/var/run/sparverius/control.sock`.
- stellerid flag: `--sparverius-socket PATH` overrides the path,
  `--no-sparverius-socket` disables the IPC (both RPCs are then
  refused plainly). The same path is given to the NETCONF server
  and to `SystemPlugin`, from the one daemon option.
- One request per connection. The client half-closes after sending
  (`shutdown(SHUT_WR)`), so the server may read to EOF or to the
  first LF, whichever it prefers.
- The client waits at most 5 seconds for the reply and never
  retries: a request whose reply was lost may already have been
  accepted, and a second request must not be sent blindly.
- Authorization is layered: stellerid enforces NACM first (both
  RPCs carry `nacm:default-deny-all`, so with NACM configured an
  explicit permit rule is required), and the socket itself is
  sparverius's gate. Sparverius should create the socket with
  restrictive permissions (e.g. `0660 root:wheel`, or root-only)
  and check the peer credentials (`getpeereid(3)` on FreeBSD)
  before acting; the `user=` field below is audit information from
  stellerid, not a credential.

## Request

One LF-terminated ASCII line, at most 1024 bytes:

```
SPARVERIUS/1 RESTART source=stellerid user=paige session=7
SPARVERIUS/1 SHUTDOWN source=stellerid user=paige session=7
```

- `SPARVERIUS/1` is the protocol name and version. A server that
  does not speak version 1 replies `ERR unsupported ...`.
- The verb is `RESTART` or `SHUTDOWN`. Nothing else exists in
  version 1; unknown verbs get `ERR unsupported ...`.
- Fields after the verb are space-separated `key=value` pairs.
  Servers must ignore unknown keys (forward compatibility within
  version 1). Known keys:
  - `source=stellerid` — who is asking (always sent by stelleri).
  - `user=<name>` — the authenticated NETCONF user the request is
    made for, percent-encoded (anything outside
    `A-Za-z0-9._@-` is `%XX`), so no username can inject fields.
    Omitted when the username is empty. For sparverius's log/audit.
  - `session=<uint>` — the NETCONF session id. For the log/audit.

## Reply

One LF-terminated ASCII line, at most 1024 bytes, sent *before*
sparverius begins stopping services (stellerid turns it into the
NETCONF rpc-reply, which RFC 7317 says SHOULD precede the
restart/shutdown):

```
OK restart accepted
OK shutdown accepted
ERR busy shutdown already in progress
ERR denied peer is not authorized
ERR unsupported unknown verb
ERR internal <message>
```

- `OK` optionally followed by a free-text message: the request was
  accepted and sparverius owns the sequencing from there. It does
  **not** mean the system has restarted/shut down.
- `ERR <code> <message>`: the request was refused and nothing was
  started. Codes are lowercase `[a-z-]+`; version 1 uses `busy`
  (a restart/shutdown is already in progress), `denied`,
  `unsupported`, and `internal`. The message is free text and is
  surfaced to the NETCONF client.
- Closing the connection without a reply, or not replying within
  the client's timeout, is reported to the NETCONF client as an
  error that says the request may already have been accepted.

## Absent socket

If the socket path is not configured, does not exist, or is not a
socket, stellerid refuses the RPC plainly (NETCONF
`operation-not-supported` with a message naming the path) and does
nothing else. That is the behavior on a system without sparverius,
or before sparverius implements this protocol: restart/shutdown
are unavailable, never emulated locally.

## What sparverius has to implement

1. Listen on the control socket (path configurable to match
   stellerid's `--sparverius-socket`), with the permissions and
   peer-credential check above.
2. Parse one request line per connection as specified; reply
   `ERR unsupported ...` to anything unrecognized.
3. On `RESTART`/`SHUTDOWN`: if a restart/shutdown is already in
   progress, reply `ERR busy ...`. Otherwise reply `OK ...`
   first, then run the normal shutdown sequencing (stop services
   including stellerid, sync, unmount, reboot or poweroff).
4. Log the `source`/`user`/`session` fields with the request.

## Version 2: jail / VM / ZFS lifecycle

Status: client implemented in stelleri (`src/kernel/Sparverius.cpp`,
plugins `JailPlugin`/`VmPlugin`/`ZfsPlugin`); the sparverius side
is specified here and still has to be implemented there. Until it
is, a commit that needs lifecycle work fails plainly with
sparverius's `ERR unsupported ...` reply (or the absent-socket
refusal), and operational state reports `supervisor=unavailable`
with that error. Nothing is emulated locally: stellerid never
calls `jail_set`, never execs bhyve, never links libzfs, and
never runs `jail`/`bhyve`/`zpool`/`zfs` commands.

### Ownership split (decided 2026-12-27)

This was the undecided split in TODO ("sparverius supervises
jails/VMs, split undecided, no unfinished code"). Decided:

- **sparverius owns process supervision**: jail prison
  create/update/remove (`jail_set`/`jail_remove`), exec-start/
  exec-stop argv (direct `execve`, never a shell), jail mounts
  and rctl rules, bhyve VM instance create/destroy and the bhyve
  process (argv built from the VM configuration), console and
  framebuffer endpoints, restart policies, dependency ordering,
  and ZFS pool import/export, dataset creation/mounting,
  snapshot create/destroy/hold/rollback and scrub (through
  libzfs/kernel interfaces on the sparverius side). Pool/dataset
  work is the supervisor's because import/mount sequencing
  belongs with boot, jail roots and VM disks, and libzfs is a
  private unstable API stellerid does not link.
- **stelleri owns configuration and networking**: the datastore
  (`stelleri-jail`, `stelleri-vm`, `stelleri-zfs`,
  `stelleri-vnet` YANG), validation, commit atomicity, interface
  loan/reclaim into vnet jails, epair pairs, and applying the
  mounted per-jail `vnet-root` tree inside the prison (forked
  `jail_attach` worker). Plugin order in one commit is ZFS, jail,
  host networking, vnet (loan + mounted tree), VM, so a single
  candidate can create a dataset, a jail on it, its vnet binding
  with a mounted address, and a VM with a zvol disk.

### Transport and framing

Same UNIX stream socket, one request per connection, half-close
after sending, no retries. Differences from version 1: request
lines may be up to 64 KiB (a full jail/VM/pool spec rides in one
line), the client waits up to 120 seconds (creating a prison,
importing a pool or starting a guest takes longer than accepting
a shutdown), and status replies are multi-line (below).

```
SPARVERIUS/2 <VERB> source=stellerid key=value key=value ...
```

Field values are percent-encoded (everything outside
`A-Za-z0-9._@/-` is `%XX`; `/` stays literal so paths and
dataset names stay readable). Keys match `[a-z0-9_.-]+`.
Repeated keys are lists; indexed keys are sub-entries
(`mount.0.destination=/dev`, `disk.0.source=zvol`,
`dataset.0.name=tank/jails/web`). Servers must ignore unknown
keys within version 2 for forward compatibility, **except** a
spec key they cannot honor: silently dropping a configured jail
parameter, disk or dataset property would store configuration as
if applied, so that is `ERR unsupported <key> ...` instead.

The spec fields in an ENSURE request are the flattened
configuration entry: leaf names as in the YANG module, leaf-lists
indexed in order (`exec-start.0=/bin/sh`, `exec-start.1=-c`),
sublist entries indexed (`mount.0.*`, `rctl.0.*`, `disk.0.*`,
`network.0.*`, `vdev.0.*`, `dataset.0.*`, `snapshot.0.*`).
Defaults the user did not set are absent; sparverius applies the
YANG defaults documented in the modules (e.g. jail `persist`
and `enabled` default true, `vnet` defaults to `inherit`).

### Verbs

| Verb | Fields | Meaning |
|---|---|---|
| `JAIL_ENSURE` | full jail spec | Create/update the prison to match; start/stop per `enabled` and `restart-policy`; mounts and rctl applied; `depends.*` started first. Recreating the prison is required when `vnet`/`path` changes on an existing jail; refuse with `ERR busy` if processes sparverius cannot restart would be killed. |
| `JAIL_REMOVE` | `name` | Stop and remove the prison, forget the definition. The jail root filesystem is never deleted. |
| `JAIL_STATUS` | `name` | Reply fields: `supervisor` (`running`/`stopped`/`absent`/`failed`), `process-count`, `error`. |
| `VM_ENSURE` | full VM spec | Create/update the guest; start/stop per `enabled`; bhyve argv from cpus/memory/firmware/disks/networks/console/framebuffer/passthrough. Changing a running guest's hardware is `ERR busy` unless sparverius restarts it per policy. |
| `VM_REMOVE` | `name` | Stop the guest, destroy the VM instance, forget the definition. Disk images/zvols are never deleted. |
| `VM_STATUS` | `name` | `supervisor`, `pid`, `console-device`, `framebuffer-endpoint`, `uptime-seconds`, `last-exit`, `error`. |
| `ZFS_POOL_ENSURE` | full pool spec (incl. `dataset.*`, `snapshot.*`) | Import or export per `enabled`; create only when `create=true` and absent, from the `vdev.*` layout; create/update datasets and snapshots to match; scrub per `scrub`. `rollback.<i>.dataset` + `rollback.<i>.snapshot` are one-shot rollback orders present only in the commit where `rollback-snapshot` changed. |
| `ZFS_POOL_REMOVE` | `name`, `destroy` | Forget the pool; destroy it (all data) only when `destroy=true`, which stelleri sends only when `destroy-on-remove` was already committed in the removed entry. |
| `ZFS_DATASET_REMOVE` | `name`, `destroy` | Forget the dataset; destroy only when `destroy=true` (same committed-flag rule). |
| `ZFS_SNAPSHOT_REMOVE` | `name`, `destroy` | Forget the snapshot; destroy only when `destroy=true`. A held snapshot refuses destruction. |
| `ZFS_POOL_STATUS` | `name` | `supervisor` (`imported`/`exported`/`absent`/`failed`), `health`, `size-bytes`, `allocated-bytes`, `free-bytes`, `fragmentation-percent`, `scrub-state`, `scrub-percent`, `snapshot-count`, `error`, plus indexed `dataset.<i>.name/present/used-bytes/available-bytes/referenced-bytes/mounted/error` and `snapshot.<i>.name/present/creation/used-bytes/error` for configured datasets/snapshots. |

ENSURE is idempotent: the same spec again is a no-op success.
ENSURE never destroys anything unconfigured: datasets, snapshots
or jails/VMs that exist but are not in the spec are left alone
(removal is only the explicit REMOVE verbs, with their committed
destroy flags), and a pool ensure does not destroy a dataset that
was removed from the spec in the same commit beyond the explicit
`ZFS_DATASET_REMOVE` stelleri sent first.
stelleri only sends ENSURE when the spec changed against the
running datastore (and for everything at startup reconcile), but
sparverius must not depend on that.

### Replies

```
OK [key=value ...]
FIELD key=value [key=value ...]
END
ERR <code> <message>
```

A bare `OK` line (connection closes) is a complete reply for
ENSURE/REMOVE. Status replies carry fields on the `OK` line
and/or `FIELD` lines and end with `END`. Values are
percent-encoded as in requests. Error codes are version 1's
(`busy`, `denied`, `unsupported`, `internal`) plus `not-found`
and `invalid`; the message is surfaced to the NETCONF client
verbatim. Closing without a reply, or timing out, is reported
as "may already have been accepted" and is never retried.

### What sparverius has to implement (version 2)

Listener design (decided, not yet implemented): sparvd already
listens on `control.sock` speaking the binary sparvctl protocol
(4-byte big-endian length + tagged values), and stellerid's
default `--sparverius-socket` is that same path expecting these
text lines. Demultiplex on the one socket: sniff the first
bytes -- `SPARVERIUS/` is a text request, anything else is a
binary frame (a sane frame length starts with 0x00, so the
sniff is unambiguous). That keeps this document and the
stellerid defaults unchanged; no second socket. The text path
reads one LF-terminated line (caps above), peer-checks like the
binary dispatch (uid 0 or the daemon's uid, else `ERR denied`),
queues the reply and closes after writing. Work that can block
(jail create, bhyve start, pool import) must not run inline in
sparvd's event loop -- it is PID 1 and blocking stalls reaping
and supervision -- so ENSURE/REMOVE run in a forked worker child
per request, replying over a pipe registered with the kqueue;
the reply goes out only when the worker completes (stelleri
waits, never retries). Order: parser + demux + version 1
RESTART/SHUTDOWN first (reply flushed before shutdown begins;
non-PID1 semantics decided explicitly, not silently emulated),
then jail, VM, ZFS -- status before ensure where possible.
Unknown spec keys in an ENSURE get `ERR unsupported <key>`.

1. The version 1 listener, plus `SPARVERIUS/2` parsing as above;
   unknown verbs/versions get `ERR unsupported ...`.
2. Jail/VM/ZFS ensure/remove/status with the semantics in the
   table, through kernel interfaces only (no shell): `jail_set`
   and friends, direct `execve` of jail commands and bhyve,
   libzfs on the sparverius side.
3. Dependency ordering (`depends.*`), restart policies, and
   state reporting honest enough for the status fields above:
   `failed` with an `error` when an ensure could not be
   completed, never `running` for a prison/guest that is not.
4. Log `source` and the verb/name with every request; audit
   destructive operations (`destroy=true`, rollback, pool
   creation) at a level that survives reboot.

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

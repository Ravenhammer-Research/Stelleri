# Control protocol

`sparvd` exposes a binary protocol on a unix stream socket
(`/var/run/sparverius/control.sock` by default, mode 0660). The C++ client lives
in `libsparv` (`sparv::ipc::Client`).

There is no JSON, no D-Bus and no text parsing.

## Framing

Every message is a frame:

```
+--------------------------+---------------------------+
| u32 payload length (BE)  | payload (0 .. 1 MiB)      |
+--------------------------+---------------------------+
```

The maximum payload is 1 MiB (`ipc::max_message_size`).

## Payloads

All integers are big-endian.

Request:

```
u8  type       = 1
u64 id         request id, echoed in the response
str method     u32 length + bytes, must not be empty
val params     encoded value (usually an object)
```

Response:

```
u8  type       = 2
u64 id
u8  ok         0 = error, 1 = success
-- if ok = 1:
val result
-- if ok = 0:
str error_code
str error_message
```

`str` is `u32 length` followed by that many bytes.

## Value encoding

A recursive tagged format:

| Tag | Type | Payload |
| --- | --- | --- |
| `0x00` | null | none |
| `0x01` | false | none |
| `0x02` | true | none |
| `0x03` | signed integer | 8 bytes, two's complement |
| `0x04` | unsigned integer | 8 bytes |
| `0x05` | string | `u32` length + bytes |
| `0x06` | array | `u32` count + values |
| `0x07` | object | `u32` count + (string key, value) pairs |

Limits: nesting depth 64, 65536 items per array/object, 1 MiB per frame. A
decoder rejects truncated input, trailing bytes, unknown tags and oversized
containers.

## Methods

| Method | Params | Result | Access |
| --- | --- | --- | --- |
| `ping` | none | `{pong: true, name, version}` | read |
| `version` | none | `{daemon, version, protocol, pid, hostname}` | read |
| `list-units` | none | `{units: [{name, kind, description, state, pid, restarts, error}]}` | read |
| `get-unit` | `{name: string}` | unit object | read |
| `validate` | `{path?: string}` | `{path, units, warnings: [string]}` | read |
| `start-unit` | `{name: string}` | `{started: [string]}` | control |
| `stop-unit` | `{name: string}` | `{stopped: [string]}` | control |
| `restart-unit` | `{name: string}` | `{restarting: string}` or `{started: [string]}` | control |
| `reload` | none | `{reloaded: true, units: integer}` | control |
| `shutdown` | none | `{shutdown: true}` | control |

"read" is available to every connected user. "control" requires the daemon's
uid or root (peer credentials from `getpeereid(3)`).

## Error codes

`invalid_argument`, `parse_error`, `not_found`, `already_exists`, `io_error`,
`protocol_error`, `permission_denied`, `not_supported`, `timeout`, `internal`.

They map to `sparv::ErrorCode` in `libsparv`.

## Example exchange

A `ping` request (`id=1`, empty object params):

```
request payload
01                          type = request
00 00 00 00 00 00 00 01      id = 1
00 00 00 04 70 69 6e 67      method = "ping"
07 00 00 00 00               params = empty object
frame: 00 00 00 13 + payload
```

The response carries the same id, `ok=1`, and a result object.

## Compatibility

The protocol is versioned through the `version` method (`protocol` field) and
`sparv::ipc::protocol_version`. Unknown methods return `not_found`. The value
format is forward compatible: unknown tags are rejected rather than skipped, so
a protocol bump is required for new types.

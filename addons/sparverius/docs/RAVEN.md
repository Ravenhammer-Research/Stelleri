# Raven: log collection and querying

Raven is Sparverius' log store: `ravend` collects messages, appends them to
journal files and answers queries; `logctl` is the client. Classic syslog
forwarding over UDP is available for interoperability with the rest of the
world.

```
 kernel (/dev/klog) --+
 syslog(3) senders ---+--> ravend --> /var/log/raven/raven-<time>.log
 native senders ------+        |            (rotated, vacuumed)
                              +--> UDP 514 forwarders
                              |
                              +--> control.sock <-- logctl
```

## Senders

| Socket | Purpose |
| --- | --- |
| `/var/run/log` | classic syslog datagrams (`syslog(3)`), parsed as RFC 3164 |
| `<runtime>/log.sock` | native datagrams, same `<PRI>tag[pid]: message` syntax |
| `/dev/klog` | kernel messages, stored as the `kernel` unit |

`ravend` never replaces a live syslog socket: if `syslogd` owns
`/var/run/log`, collection from it is skipped with a warning. Without
`/dev/klog` access (non-root) kernel collection is skipped too.

## Journal file format

One directory (`/var/log/raven` by default) holds append-only files named
`raven-<created_usec>.log`. All integers are little-endian.

File header (128 bytes):

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 8 | magic `RAVEN1\0\0` |
| 8 | 4 | format version (1) |
| 12 | 4 | header size (128) |
| 16 | 8 | creation time, microseconds since the epoch |
| 24 | 16 | machine id (`/etc/machine-id` when present) |
| 40 | 16 | boot id (reused while the same boot is detected, see below) |

Entries follow, each one a record:

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 4 | record length (including this field) |
| 4 | 4 | record type (1 = entry) |
| 8 | 8 | realtime timestamp, microseconds |
| 16 | 8 | monotonic timestamp, microseconds |
| 24 | 4 | pid |
| 28 | 1 | syslog priority (facility * 8 + severity) |
| 29 | 3 | reserved |
| 32 | 4 | unit length |
| 36 | 4 | message length |
| 40 | ... | unit, then message |

Limits: unit 256 bytes, message 1 MiB. Readers stop at a short or corrupt
record at the end (crash-safe append) and report the file as truncated.

The boot id lives in `<runtime>/boot_id` together with the boot time; it is
reused while the boot time matches and regenerated after a reboot, which is
what `logctl -b` groups on.

## Control protocol

`<runtime>/control.sock`, mode 0660, using the same binary framing as
`docs/PROTOCOL.md`. Methods: `ping`, `version`, `query`, `stats`, `vacuum`,
`rotate`. `vacuum` and `rotate` require the daemon user or root; queries are
open to any connected user.

`query` parameters: `units` (array of glob patterns), `priority` (maximum
severity), `boot` (0 = current, -1 = previous, ...), `since_usec`,
`until_usec`, `limit`. The result is `{entries: [{time_usec, monotonic_usec,
unit, pid, priority, message}], truncated}` capped at 1000 entries per call.

## logctl

```
logctl                       all entries (up to the per-query cap)
logctl -u sshd.service       filter by unit (globs allowed, repeatable)
logctl -k                    kernel messages
logctl -p err                severity threshold
logctl -b [-1]               current or previous boot
logctl --since 10:00 --until 11:00
logctl -n 50 -f              tail and follow
logctl -o short|verbose|cat
logctl --disk-usage | --vacuum-size 512M | --rotate
```

`-f` polls the control socket with a cursor and de-duplicates the entries at
the cursor timestamp; a streaming subscription is future work.

## Forwarding

`ravend --forward host[:port]` (repeatable, UDP, default port 514) emits one
RFC 3164 datagram per stored entry: `<PRI>Mmm dd hh:mm:ss hostname tag[pid]:
message`. Datagrams are truncated to 1024 bytes and non-printing characters
are replaced. Sends are best effort: a full socket buffer drops the datagram
and counts it (`dropped` in `stats`). Only locally collected entries are
forwarded, so feeding `syslogd` cannot loop back into raven.

## Rotation

A file is rotated when it reaches `--max-file-size` (default 64M); the oldest
files are removed once the store exceeds `--max-total-size` (default 1G), or on
demand with `--vacuum-size`. `logctl --rotate` starts a new file.

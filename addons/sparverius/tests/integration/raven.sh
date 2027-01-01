#!/bin/sh
# ravend + raven: collection from the native and syslog datagram sockets,
# querying/filtering/formats/follow, rotation, vacuuming (on demand and by
# size cap), restart persistence and UDP forwarding to a classic syslog port.
set -eu

ravend="$1"
raven="$2"

workdir=$(mktemp -d "${TMPDIR:-/tmp}/sparv-raven.XXXXXX")
daemon_pid=""
receiver_pid=""
follow_pid=""

cleanup() {
  if [ -n "$follow_pid" ]; then
    kill "$follow_pid" 2>/dev/null || true
    wait "$follow_pid" 2>/dev/null || true
  fi
  if [ -n "$daemon_pid" ]; then
    kill "$daemon_pid" 2>/dev/null || true
    wait "$daemon_pid" 2>/dev/null || true
  fi
  if [ -n "$receiver_pid" ]; then
    kill "$receiver_pid" 2>/dev/null || true
    wait "$receiver_pid" 2>/dev/null || true
  fi
  rm -rf "$workdir"
}
trap cleanup EXIT

wait_for_socket() {
  tries=0
  while [ ! -S "$1" ] && [ "$tries" -lt 100 ]; do
    sleep 0.1
    tries=$((tries + 1))
  done
  if [ ! -S "$1" ]; then
    echo "ravend did not create $1" >&2
    exit 1
  fi
}

send_entry() {
  printf '%s\n' "$2" | nc -u -U -w0 "$1"
}

mkdir -p "$workdir/store" "$workdir/run"
socket="$workdir/run/control.sock"

# UDP 514-style receiver for the forward test.
nc -u -l 127.0.0.1 15514 > "$workdir/forwarded.txt" &
receiver_pid=$!

"$ravend" --storage-dir "$workdir/store" --runtime-dir "$workdir/run" \
  --syslog-socket "$workdir/run/syslog.sock" \
  --forward 127.0.0.1:15514 --max-file-size 1K --log-level error &
daemon_pid=$!

wait_for_socket "$socket"
wait_for_socket "$workdir/run/log.sock"

send_entry "$workdir/run/log.sock" '<30>sshd[42]: hello raven'
send_entry "$workdir/run/log.sock" '<11>sshd[43]: an error raven'
send_entry "$workdir/run/syslog.sock" '<13>cron[7]: from syslog socket'
send_entry "$workdir/run/log.sock" '<12>sshd[44]: a warning raven'
send_entry "$workdir/run/log.sock" '<14>sshd[45]: an info raven'
send_entry "$workdir/run/log.sock" '<6>kernel: kernel raven'
sleep 0.5

# Query and filter.
"$raven" --socket "$socket" -n 10 | grep -q 'hello raven'
"$raven" --socket "$socket" -u sshd -o cat | grep -qx 'hello raven'
"$raven" --socket "$socket" -u 'cron*' -o cat | grep -qx 'from syslog socket'
if "$raven" --socket "$socket" -u nginx -o cat | grep -q .; then
  echo "unit filter did not filter" >&2
  exit 1
fi
"$raven" --socket "$socket" -p err -o cat | grep -q 'an error raven'
if "$raven" --socket "$socket" -p crit -o cat | grep -q .; then
  echo "severity filter did not filter" >&2
  exit 1
fi
# -p is a threshold: warning admits err and warning, not info.
"$raven" --socket "$socket" -p warning -o cat | grep -qx 'a warning raven'
if "$raven" --socket "$socket" -p warning -o cat | grep -qx 'an info raven'; then
  echo "severity threshold admitted info" >&2
  exit 1
fi

# Repeated -u is a union; -k is the kernel unit; -n keeps the newest.
"$raven" --socket "$socket" -u sshd -u cron -o cat | grep -qx 'hello raven'
"$raven" --socket "$socket" -u sshd -u cron -o cat | grep -qx 'from syslog socket'
"$raven" --socket "$socket" -k -o cat | grep -qx 'kernel raven'
if "$raven" --socket "$socket" -k -o cat | grep -qx 'hello raven'; then
  echo "kernel filter admitted a userland entry" >&2
  exit 1
fi
"$raven" --socket "$socket" -n 1 -o cat | grep -qx 'kernel raven'
if [ "$("$raven" --socket "$socket" -n 2 -o cat | wc -l)" -ne 2 ]; then
  echo "-n 2 did not limit the query" >&2
  exit 1
fi

# Output formats.
"$raven" --socket "$socket" -o short | grep -q 'sshd\[42\]: hello raven'
"$raven" --socket "$socket" -u cron -o verbose | grep -qx 'UNIT     cron'
"$raven" --socket "$socket" -u cron -o verbose | grep -qx 'PID      7'
"$raven" --socket "$socket" -u cron -o verbose | grep -qx 'PRIORITY notice (5)'
"$raven" --socket "$socket" -u cron -o verbose | grep -qx 'MESSAGE  from syslog socket'

# Time bounds and boot selection.
"$raven" --socket "$socket" --since @1 -o cat | grep -qx 'hello raven'
"$raven" --socket "$socket" --until @4102444800 -o cat | grep -qx 'hello raven'
if "$raven" --socket "$socket" --since @4102444800 -o cat | grep -q .; then
  echo "--since in the future returned entries" >&2
  exit 1
fi
if "$raven" --socket "$socket" --until @1 -o cat | grep -q .; then
  echo "--until in the past returned entries" >&2
  exit 1
fi
"$raven" --socket "$socket" -b 0 -o cat | grep -qx 'hello raven'
if "$raven" --socket "$socket" -b -1 -o cat > "$workdir/boot.txt" 2>&1; then
  echo "previous boot query succeeded with only one boot recorded" >&2
  exit 1
fi
grep -q 'not recorded' "$workdir/boot.txt"

# Bad arguments are rejected before connecting.
for bad in "-p loud" "--vacuum-size bogus" "--output bogus" "--bogus"; do
  # shellcheck disable=SC2086 # $bad is a fixed two-word test case
  if "$raven" --socket "$socket" $bad > /dev/null 2>&1; then
    echo "raven accepted bad arguments: $bad" >&2
    exit 1
  fi
done

# Follow prints the tail, then each new entry exactly once.
"$raven" --socket "$socket" -f -o cat > "$workdir/follow.txt" &
follow_pid=$!
sleep 0.5
send_entry "$workdir/run/log.sock" '<14>followed[1]: follow raven entry'
sleep 0.7
kill "$follow_pid"
wait "$follow_pid" 2>/dev/null || true
follow_pid=""
grep -qx 'follow raven entry' "$workdir/follow.txt"
if [ "$(grep -cx 'follow raven entry' "$workdir/follow.txt")" -ne 1 ]; then
  echo "follow printed a new entry more than once" >&2
  cat "$workdir/follow.txt" >&2
  exit 1
fi

# Forwarding produced an RFC 3164 datagram.
tries=0
while [ ! -s "$workdir/forwarded.txt" ] && [ "$tries" -lt 50 ]; do
  sleep 0.1
  tries=$((tries + 1))
done
grep -q '<30>' "$workdir/forwarded.txt"
grep -q 'sshd\[42\]: hello raven' "$workdir/forwarded.txt"

# Rotation: many entries split the journal into several files.
count=0
while [ "$count" -lt 12 ]; do
  printf '<14>noisy[1]: entry number %d with some padding to fill the journal file\n' "$count" |
    nc -u -U -w0 "$workdir/run/log.sock"
  count=$((count + 1))
done
sleep 0.5
if [ "$(ls "$workdir/store" | wc -l)" -lt 2 ]; then
  echo "journal did not rotate" >&2
  ls -l "$workdir/store" >&2
  exit 1
fi

# disk-usage and explicit rotation through the control socket: rotation
# starts exactly one new file and entries land on either side of it.
"$raven" --socket "$socket" --disk-usage | grep -q 'Raven journal'
files_before=$(ls "$workdir/store" | wc -l)
"$raven" --socket "$socket" --rotate | grep -q 'Rotated'
files_after=$(ls "$workdir/store" | wc -l)
if [ "$files_after" -ne $((files_before + 1)) ]; then
  echo "explicit rotate went from $files_before to $files_after files" >&2
  exit 1
fi
send_entry "$workdir/run/log.sock" '<14>after-rotate[1]: post rotation entry'
sleep 0.3
"$raven" --socket "$socket" -b 0 -o cat | grep -q 'post rotation entry'
"$raven" --socket "$socket" -o cat | grep -qx 'hello raven'

# Restart: the store is rescanned, the boot id is reused, old entries are
# still queryable and new ones append to a fresh file.
kill "$daemon_pid"
wait "$daemon_pid" || true
daemon_pid=""
"$ravend" --storage-dir "$workdir/store" --runtime-dir "$workdir/run" \
  --syslog-socket "$workdir/run/syslog.sock" \
  --forward 127.0.0.1:15514 --max-file-size 1K --log-level error &
daemon_pid=$!
wait_for_socket "$socket"
wait_for_socket "$workdir/run/log.sock"
"$raven" --socket "$socket" -b 0 -o cat | grep -qx 'hello raven'
"$raven" --socket "$socket" -b 0 -o cat | grep -qx 'post rotation entry'
send_entry "$workdir/run/log.sock" '<14>after-restart[1]: after restart entry'
sleep 0.3
"$raven" --socket "$socket" -o cat | grep -qx 'after restart entry'

# Vacuum to almost nothing removes every file but the active one, and the
# entries in the removed files are gone from queries.
if [ "$(ls "$workdir/store" | wc -l)" -lt 2 ]; then
  echo "expected several journal files before vacuuming" >&2
  exit 1
fi
"$raven" --socket "$socket" --vacuum-size 1 | grep -Eq 'Vacuumed [1-9][0-9]* file\(s\)'
if [ "$(ls "$workdir/store" | wc -l)" -ne 1 ]; then
  echo "vacuum left more than the active journal file" >&2
  ls -l "$workdir/store" >&2
  exit 1
fi
"$raven" --socket "$socket" --disk-usage | grep -q '(1 file(s))'
"$raven" --socket "$socket" -o cat | grep -qx 'after restart entry'
if "$raven" --socket "$socket" -o cat | grep -qx 'hello raven'; then
  echo "vacuumed entries are still queryable" >&2
  exit 1
fi

kill "$daemon_pid"
wait "$daemon_pid" || true
daemon_pid=""

# The size cap vacuums on its own: with a 1K file size and a 2K total,
# rotation plus automatic vacuuming keep the store within the cap and
# only the newest entries survive.
mkdir -p "$workdir/store2" "$workdir/run2"
socket2="$workdir/run2/control.sock"
"$ravend" --storage-dir "$workdir/store2" --runtime-dir "$workdir/run2" \
  --syslog-socket "$workdir/run2/syslog.sock" \
  --max-file-size 1K --max-total-size 2K --log-level error &
daemon_pid=$!
wait_for_socket "$socket2"
wait_for_socket "$workdir/run2/log.sock"
count=0
while [ "$count" -lt 40 ]; do
  printf '<14>noisy[1]: auto entry %d with some padding to fill the journal file\n' "$count" |
    nc -u -U -w0 "$workdir/run2/log.sock"
  count=$((count + 1))
done
sleep 0.5
total=0
for file in "$workdir/store2"/*; do
  size=$(wc -c < "$file")
  total=$((total + size))
done
if [ "$total" -gt 2048 ]; then
  echo "store is $total bytes, over the 2K cap" >&2
  ls -l "$workdir/store2" >&2
  exit 1
fi
"$raven" --socket "$socket2" -o cat | grep -q 'auto entry 39 '
if "$raven" --socket "$socket2" -o cat | grep -q 'auto entry 0 '; then
  echo "automatic vacuum kept the oldest entries" >&2
  exit 1
fi
"$raven" --socket "$socket2" --disk-usage | grep -q 'Raven journal'

kill "$daemon_pid"
wait "$daemon_pid" || true
daemon_pid=""

echo "raven integration test passed"

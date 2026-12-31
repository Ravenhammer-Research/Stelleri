#!/bin/sh
# ravend + logctl: collection from the native and syslog datagram sockets,
# querying/filtering, rotation and UDP forwarding to a classic syslog port.
set -eu

ravend="$1"
logctl="$2"

workdir=$(mktemp -d "${TMPDIR:-/tmp}/sparv-raven.XXXXXX")
daemon_pid=""
receiver_pid=""

cleanup() {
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

mkdir -p "$workdir/store" "$workdir/run"
socket="$workdir/run/control.sock"

# UDP 514-style receiver for the forward test.
nc -u -l 127.0.0.1 15514 > "$workdir/forwarded.txt" &
receiver_pid=$!

"$ravend" --storage-dir "$workdir/store" --runtime-dir "$workdir/run" \
  --syslog-socket "$workdir/run/syslog.sock" \
  --forward 127.0.0.1:15514 --max-file-size 1K --log-level error &
daemon_pid=$!

tries=0
while [ ! -S "$socket" ] && [ "$tries" -lt 100 ]; do
  sleep 0.1
  tries=$((tries + 1))
done
if [ ! -S "$socket" ]; then
  echo "ravend did not create the control socket" >&2
  exit 1
fi

tries=0
while [ ! -S "$workdir/run/log.sock" ] && [ "$tries" -lt 50 ]; do
  sleep 0.1
  tries=$((tries + 1))
done

printf '<30>sshd[42]: hello raven\n' | nc -u -U -w1 "$workdir/run/log.sock"
printf '<11>sshd[43]: an error raven\n' | nc -u -U -w1 "$workdir/run/log.sock"
printf '<13>cron[7]: from syslog socket\n' | nc -u -U -w1 "$workdir/run/syslog.sock"
sleep 0.5

# Query and filter.
"$logctl" --socket "$socket" -n 10 | grep -q 'hello raven'
"$logctl" --socket "$socket" -u sshd -o cat | grep -qx 'hello raven'
"$logctl" --socket "$socket" -u 'cron*' -o cat | grep -qx 'from syslog socket'
if "$logctl" --socket "$socket" -u nginx -o cat | grep -q .; then
  echo "unit filter did not filter" >&2
  exit 1
fi
"$logctl" --socket "$socket" -p err -o cat | grep -q 'an error raven'
if "$logctl" --socket "$socket" -p crit -o cat | grep -q .; then
  echo "severity filter did not filter" >&2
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
    nc -u -U -w1 "$workdir/run/log.sock"
  count=$((count + 1))
done
sleep 0.5
if [ "$(ls "$workdir/store" | wc -l)" -lt 2 ]; then
  echo "journal did not rotate" >&2
  ls -l "$workdir/store" >&2
  exit 1
fi

# disk-usage / rotate / vacuum through the control socket.
"$logctl" --socket "$socket" --disk-usage | grep -q 'Raven journal'
"$logctl" --socket "$socket" --rotate | grep -q 'Rotated'
printf '<14>after-rotate[1]: post rotation entry\n' | nc -u -U -w1 "$workdir/run/log.sock"
sleep 0.3
"$logctl" --socket "$socket" -b 0 -o cat | grep -q 'post rotation entry'
"$logctl" --socket "$socket" --vacuum-size 64K | grep -q 'Vacuumed'
"$logctl" --socket "$socket" --disk-usage | grep -q 'Raven journal'

kill "$daemon_pid"
wait "$daemon_pid" || true
daemon_pid=""

echo "raven integration test passed"

#!/bin/sh
# Device units: a .device unit activates on a matching devd event, starts the
# units in its .wants directory and deactivates on the detach event.
#
# Uses a fake devd socket in a temporary directory; the real devd(8) and the
# real /var/run/devd.seqpacket.pipe are never touched. Runs unprivileged.
set -eu

daemon="$1"
ctl="$2"
sender="$3"

workdir=$(mktemp -d "${TMPDIR:-/tmp}/sparv-devd.XXXXXX")
daemon_pid=""
sender_pid=""

cleanup() {
  if [ -n "$daemon_pid" ]; then
    kill "$daemon_pid" 2>/dev/null || true
    wait "$daemon_pid" 2>/dev/null || true
  fi
  if [ -n "$sender_pid" ]; then
    kill "$sender_pid" 2>/dev/null || true
    wait "$sender_pid" 2>/dev/null || true
  fi
  rm -rf "$workdir"
}
trap cleanup EXIT

mkdir -p "$workdir/units" "$workdir/run" "$workdir/log"

cat > "$workdir/units/da0.device" <<'EOF'
[Unit]
Description=Fake iSCSI disk

[Device]
Match=system=DEVFS
Match=cdev=da0
EOF

cat > "$workdir/units/trigger.service" <<EOF
[Service]
Type=oneshot
ExecStart=/bin/sh -c "echo triggered >> $workdir/triggered.log"
EOF

mkdir -p "$workdir/units/da0.device.wants"
ln -s ../trigger.service "$workdir/units/da0.device.wants/trigger.service"

# The fake devd reports an attach, then the matching detach 3 seconds later.
"$sender" "$workdir/devd.sock" 3000 \
  "!system=DEVFS subsystem=CDEV type=CREATE cdev=da0" \
  "!system=DEVFS subsystem=CDEV type=DESTROY cdev=da0" &
sender_pid=$!

"$daemon" --config-dir "$workdir/units" --runtime-dir "$workdir/run" \
  --log-dir "$workdir/log" --devd-socket "$workdir/devd.sock" --log-level debug &
daemon_pid=$!

socket="$workdir/run/control.sock"
tries=0
while [ ! -S "$socket" ] && [ "$tries" -lt 100 ]; do
  sleep 0.1
  tries=$((tries + 1))
done
if [ ! -S "$socket" ]; then
  echo "daemon did not create the control socket" >&2
  exit 1
fi

wait_for_state() {
  unit_name="$1"
  wanted="$2"
  _tries=0
  while ! "$ctl" --socket "$socket" status "$unit_name" | grep -q "State: *$wanted"; do
    sleep 0.1
    _tries=$((_tries + 1))
    if [ "$_tries" -ge 150 ]; then
      echo "timed out waiting for $unit_name to become $wanted" >&2
      "$ctl" --socket "$socket" status "$unit_name" >&2 || true
      exit 1
    fi
  done
}

# Attach: the device becomes available and starts its wanted units.
wait_for_state da0.device active
tries=0
while [ ! -f "$workdir/triggered.log" ] && [ "$tries" -lt 100 ]; do
  sleep 0.1
  tries=$((tries + 1))
done
if [ ! -f "$workdir/triggered.log" ]; then
  echo "device attach did not start the wanted service" >&2
  exit 1
fi

# Detach: the device unit goes inactive again.
wait_for_state da0.device inactive

"$ctl" --socket "$socket" shutdown
wait "$daemon_pid"
daemon_pid=""
wait "$sender_pid" || true
sender_pid=""

echo "devd integration test passed"

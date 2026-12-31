#!/bin/sh
# Real jail lifecycle test. Requires root; skips (exit 77) otherwise.
set -eu

daemon="$1"
ctl="$2"

if [ "$(id -u)" -ne 0 ]; then
  echo "skipping jail integration test: requires root" >&2
  exit 77
fi

workdir=$(mktemp -d "${TMPDIR:-/tmp}/sparv-jail.XXXXXX")
daemon_pid=""
jail_name="sparv-test-jail-$$"

cleanup() {
  if [ -n "$daemon_pid" ]; then
    kill "$daemon_pid" 2>/dev/null || true
    wait "$daemon_pid" 2>/dev/null || true
  fi
  rm -rf "$workdir"
}
trap cleanup EXIT

mkdir -p "$workdir/units" "$workdir/run" "$workdir/log"

# path=/ keeps the test jail usable without building a full userland: the
# jailed process can still execute /bin/sh.
cat > "$workdir/units/test.jail" <<EOF
[Jail]
name=$jail_name
path=/
persist=1
EOF

cat > "$workdir/units/injail.service" <<EOF
[Service]
Type=oneshot
ExecStart=/bin/sh -c "sysctl -n security.jail.jailed > $workdir/jailed"
Jail=test.jail
EOF

"$daemon" --config-dir "$workdir/units" --runtime-dir "$workdir/run" \
  --log-dir "$workdir/log" --log-level error &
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

"$ctl" --socket "$socket" ping
"$ctl" --socket "$socket" start test.jail
"$ctl" --socket "$socket" status test.jail | grep -Eq 'JID: *[0-9]+'
/usr/sbin/jls -j "$jail_name" jid > /dev/null

# The service is attached to the jail before exec.
"$ctl" --socket "$socket" start injail.service
sleep 0.3
if ! grep -qx 1 "$workdir/jailed"; then
  echo "service did not run inside the jail" >&2
  exit 1
fi

"$ctl" --socket "$socket" stop test.jail
if /usr/sbin/jls -j "$jail_name" jid > /dev/null 2>&1; then
  echo "jail still exists after stop" >&2
  exit 1
fi

# ChrootDirectory (root only): a static /rescue/sh is copied into the chroot.
mkdir -p "$workdir/chroot/bin"
cp /rescue/sh "$workdir/chroot/bin/sh"
cat > "$workdir/units/chroot.service" <<EOF
[Service]
Type=oneshot
ExecStart=/bin/sh -c "echo chrooted > /marker"
ChrootDirectory=$workdir/chroot
EOF
"$ctl" --socket "$socket" reload
"$ctl" --socket "$socket" start chroot.service
sleep 0.3
grep -qx 'chrooted' "$workdir/chroot/marker"

"$ctl" --socket "$socket" shutdown
wait "$daemon_pid"
daemon_pid=""

echo "jail integration test passed"

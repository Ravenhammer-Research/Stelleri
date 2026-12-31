#!/bin/sh
# Exercises the sparv-init -> sparvd handoff with --pid1 forced inside a jail.
# FreeBSD jails do not remap pids, so a jail cannot provide a real PID 1; this
# validates the init path without rebooting the host. Requires root.
set -eu

init_bin="$1"
daemon="$2"
ctl="$3"

make_absolute() {
  case "$1" in
    /*) printf '%s' "$1" ;;
    *) printf '%s/%s' "$(pwd)" "$1" ;;
  esac
}
init_bin=$(make_absolute "$init_bin")
daemon=$(make_absolute "$daemon")
ctl=$(make_absolute "$ctl")

if [ "$(id -u)" -ne 0 ]; then
  echo "skipping init integration test: requires root" >&2
  exit 77
fi

workdir=$(mktemp -d "${TMPDIR:-/tmp}/sparv-init.XXXXXX")
jail_name="sparv-init-test-$$"
jail_pid=""

cleanup() {
  if [ -n "$jail_pid" ]; then
    kill "$jail_pid" 2>/dev/null || true
    wait "$jail_pid" 2>/dev/null || true
  fi
  /usr/sbin/jail -r "$jail_name" 2>/dev/null || true
  rm -rf "$workdir"
}
trap cleanup EXIT

mkdir -p "$workdir/units" "$workdir/run" "$workdir/log"

cat > "$workdir/units/demo.service" <<EOF
[Service]
Type=oneshot
ExecStart=/bin/sh -c "echo ran > $workdir/ran"
EOF

cat > "$workdir/init-wrapper" <<EOF
#!/bin/sh
exec "$init_bin" --skip-mount --pid1 --daemon "$daemon" \\
  --config-dir "$workdir/units" --runtime-dir "$workdir/run" --log-dir "$workdir/log"
EOF
chmod +x "$workdir/init-wrapper"

cat > "$workdir/jail.conf" <<EOF
$jail_name {
  path = "/";
  host.hostname = "$jail_name";
  exec.start = "$workdir/init-wrapper";
}
EOF

/usr/sbin/jail -c -f "$workdir/jail.conf" "$jail_name" &
jail_pid=$!

socket="$workdir/run/control.sock"
tries=0
while [ ! -S "$socket" ] && [ "$tries" -lt 100 ]; do
  sleep 0.1
  tries=$((tries + 1))
done
if [ ! -S "$socket" ]; then
  echo "init did not start sparvd" >&2
  exit 1
fi

"$ctl" --socket "$socket" ping
"$ctl" --socket "$socket" start demo.service
sleep 0.3
if [ ! -f "$workdir/ran" ]; then
  echo "service did not run under init" >&2
  exit 1
fi

"$ctl" --socket "$socket" shutdown
wait "$jail_pid" || true
jail_pid=""

if /usr/sbin/jls -j "$jail_name" jid > /dev/null 2>&1; then
  echo "jail still exists after init shutdown" >&2
  exit 1
fi

echo "init integration test passed"

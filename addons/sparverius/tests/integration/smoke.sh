#!/bin/sh
set -eu

daemon="$1"
ctl="$2"
notify_helper="$3"
socket_helper="$4"

workdir=$(mktemp -d "${TMPDIR:-/tmp}/sparv-integration.XXXXXX")
daemon_pid=""

cleanup() {
  if [ -n "$daemon_pid" ]; then
    kill "$daemon_pid" 2>/dev/null || true
    wait "$daemon_pid" 2>/dev/null || true
  fi
  rm -rf "$workdir"
}
trap cleanup EXIT

mkdir -p "$workdir/units" "$workdir/run" "$workdir/log"

cat > "$workdir/units/test.service" <<'EOF'
[Unit]
Description=Integration test service

[Service]
Type=simple
ExecStart=/bin/sleep 60
EOF

cat > "$workdir/units/oneshot.service" <<'EOF'
[Service]
Type=oneshot
ExecStart=/bin/sh -c "echo hello from oneshot"
EOF

cat > "$workdir/units/stopcmd.service" <<EOF
[Service]
Type=simple
ExecStart=/bin/sleep 60
ExecStop=/bin/sh -c "echo stop-ran >> $workdir/stop.log"
EOF

cat > "$workdir/units/forking.service" <<EOF
[Service]
Type=forking
ExecStart=/bin/sh -c 'sleep 60 & echo \$! > $workdir/forking.pid'
PIDFile=$workdir/forking.pid
EOF

cat > "$workdir/units/notify.service" <<EOF
[Service]
Type=notify
ExecStart=$notify_helper
EOF

cat > "$workdir/units/echo.socket" <<EOF
[Socket]
ListenStream=$workdir/echo.sock
EOF

cat > "$workdir/units/echo.service" <<EOF
[Service]
Type=simple
ExecStart=$socket_helper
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

"$ctl" --socket "$socket" ping

# Plain supervision.
"$ctl" --socket "$socket" start test.service
wait_for_state test.service active
"$ctl" --socket "$socket" stop test.service
wait_for_state test.service inactive

# Oneshot + log capture.
"$ctl" --socket "$socket" start oneshot.service
sleep 0.3
"$ctl" --socket "$socket" --log-dir "$workdir/log" logs oneshot.service | grep -q 'hello from oneshot'

# ExecStop runs before the service is signalled.
"$ctl" --socket "$socket" start stopcmd.service
wait_for_state stopcmd.service active
"$ctl" --socket "$socket" stop stopcmd.service
wait_for_state stopcmd.service inactive
grep -q 'stop-ran' "$workdir/stop.log"

# Type=forking adopts the daemon from PIDFile and can stop it later.
"$ctl" --socket "$socket" start forking.service
wait_for_state forking.service active
"$ctl" --socket "$socket" status forking.service | grep -Eq 'PID: *[0-9]+'
"$ctl" --socket "$socket" stop forking.service
wait_for_state forking.service inactive

# The launcher may exit before the daemon has written its PIDFile.
cat > "$workdir/units/forking-delayed.service" <<EOF
[Service]
Type=forking
ExecStart=/bin/sh -c 'sleep 60 & child=\$!; (sleep 0.3; echo \$child > $workdir/delayed.pid) &'
PIDFile=$workdir/delayed.pid
EOF
"$ctl" --socket "$socket" reload
"$ctl" --socket "$socket" start forking-delayed.service
wait_for_state forking-delayed.service active
"$ctl" --socket "$socket" stop forking-delayed.service
wait_for_state forking-delayed.service inactive

# sd_notify-compatible readiness.
"$ctl" --socket "$socket" start notify.service
wait_for_state notify.service active
"$ctl" --socket "$socket" stop notify.service
wait_for_state notify.service inactive

# Timer units start their service repeatedly.
cat > "$workdir/units/tick.service" <<EOF
[Service]
Type=oneshot
ExecStart=/bin/sh -c "echo tick >> $workdir/ticks.log"
EOF
cat > "$workdir/units/tick.timer" <<'EOF'
[Timer]
OnActiveSec=200ms
OnUnitActiveSec=200ms
EOF
"$ctl" --socket "$socket" reload
"$ctl" --socket "$socket" start tick.timer
wait_for_state tick.timer active
sleep 1
ticks=$(wc -l < "$workdir/ticks.log")
if [ "$ticks" -lt 2 ]; then
  echo "expected at least 2 timer activations, got $ticks" >&2
  exit 1
fi
"$ctl" --socket "$socket" stop tick.timer

# enable/disable manages the [Install] symlinks.
cat > "$workdir/units/work.target" <<'EOF'
[Unit]
Description=Work target
EOF
cat > "$workdir/units/enabled.service" <<'EOF'
[Service]
Type=oneshot
ExecStart=/usr/bin/true
RemainAfterExit=yes

[Install]
WantedBy=work.target
EOF
"$ctl" --socket "$socket" reload
"$ctl" --socket "$socket" enable enabled.service
"$ctl" --socket "$socket" start work.target
wait_for_state enabled.service active
"$ctl" --socket "$socket" stop work.target
wait_for_state enabled.service inactive
"$ctl" --socket "$socket" disable enabled.service
"$ctl" --socket "$socket" start work.target
sleep 0.2
"$ctl" --socket "$socket" status enabled.service | grep -q 'State: *inactive'
"$ctl" --socket "$socket" stop work.target

# bhyve VM lifecycle, using fake bhyve/bhyvectl binaries (no guest needed).
cat > "$workdir/fake-bhyve" <<EOF
#!/bin/sh
echo "\$@" >> "$workdir/bhyve-args"
exec /bin/sleep 3600
EOF
chmod +x "$workdir/fake-bhyve"
cat > "$workdir/fake-bhyvectl" <<EOF
#!/bin/sh
echo "\$@" >> "$workdir/bhyvectl-args"
exit 0
EOF
chmod +x "$workdir/fake-bhyvectl"
cat > "$workdir/units/fakevm.vm" <<EOF
[VM]
Name=fakevm
Memory=128M
VCPUs=2
BhyvePath=$workdir/fake-bhyve
BhyvectlPath=$workdir/fake-bhyvectl
EOF
"$ctl" --socket "$socket" reload
"$ctl" --socket "$socket" start fakevm.vm
wait_for_state fakevm.vm active
"$ctl" --socket "$socket" status fakevm.vm | grep -Eq 'PID: *[0-9]+'
grep -q -- '-c 2 -m 128M' "$workdir/bhyve-args"
"$ctl" --socket "$socket" stop fakevm.vm
wait_for_state fakevm.vm inactive
grep -q -- '--destroy --vm=fakevm' "$workdir/bhyvectl-args"

# RLIMIT_NOFILE.
cat > "$workdir/units/limit.service" <<'EOF'
[Service]
Type=oneshot
ExecStart=/bin/sh -c "ulimit -n"
LimitNOFILE=64
EOF
"$ctl" --socket "$socket" reload
"$ctl" --socket "$socket" start limit.service
sleep 0.3
"$ctl" --socket "$socket" --log-dir "$workdir/log" logs limit.service | grep -qx '64'

# Socket activation: connecting to the socket starts the service and the
# listening fd is passed as fd 3 (LISTEN_FDS).
"$ctl" --socket "$socket" start echo.socket
wait_for_state echo.socket active
printf 'connect\n' | nc -N -U "$workdir/echo.sock" > "$workdir/echo.out"
grep -q 'hello from socket activation' "$workdir/echo.out"
wait_for_state echo.service inactive
"$ctl" --socket "$socket" stop echo.socket

"$ctl" --socket "$socket" shutdown
wait "$daemon_pid"
daemon_pid=""

echo "integration smoke test passed"

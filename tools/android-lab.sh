#!/bin/sh
# Dedicated external Android SDK/AVD; no host ADB devices or accounts.
set -eu
project_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
lab_root="${APPSEC_ANDROID_LAB_ROOT:-$HOME/.local/share/appsec-android}"
case "$lab_root" in /*) ;; *) printf '%s\n' 'APPSEC_ANDROID_LAB_ROOT must be an absolute path.' >&2; exit 1;; esac
export ANDROID_HOME="$lab_root/android-sdk"
export ANDROID_SDK_ROOT="$ANDROID_HOME"
export ANDROID_USER_HOME="$lab_root/android-user"
export ANDROID_AVD_HOME="$ANDROID_USER_HOME/avd"
export ANDROID_EMULATOR_HOME="$ANDROID_USER_HOME"
export ANDROID_ADB_SERVER_PORT=5038
export PATH="$ANDROID_HOME/platform-tools:$PATH"
unset ADB_SERVER_SOCKET
export ADB_VENDOR_KEYS="$ANDROID_USER_HOME/adbkey"
mkdir -p "$ANDROID_AVD_HOME"
name=appsec-lab-api30
port=5554
profile=appsec-lab
container=appsec-lab-mobsf
remote_socket=/tmp/appsec-android-adb-$$.sock
colima_ssh="$HOME/.colima/_lima/colima-$profile/ssh.config"
ssh_host="lima-colima-$profile"
control_socket="$project_root/data/ad.sock"
docker_socket="unix://$HOME/.colima/$profile/docker.sock"
emulator="$ANDROID_HOME/emulator/emulator"
adb="$ANDROID_HOME/platform-tools/adb"
case "${1:-status}" in
  create)
    [ -x "$emulator" ] && [ -x "$adb" ] || { printf '%s\n' 'Install the approved Android SDK packages first.' >&2; exit 1; }
    if [ ! -f "$ANDROID_AVD_HOME/$name.ini" ]; then
      printf 'no\n' | "$ANDROID_HOME/cmdline-tools/latest/bin/avdmanager" create avd --name "$name" --package 'system-images;android-30;default;arm64-v8a'
    fi
    ;;
  start)
    [ -f "$ANDROID_AVD_HOME/$name.ini" ] || { printf '%s\n' 'Create the disposable AVD first.' >&2; exit 1; }
    [ -x "$emulator" ] && [ -x "$adb" ] || exit 1
    if lsof -nP -iTCP:5554 -iTCP:5555 -sTCP:LISTEN | grep -q LISTEN; then
      printf '%s\n' 'The dedicated emulator ports are already in use.' >&2; exit 1
    fi
    # The emulator and its descendants cannot initiate network connections.
    # Restrict incoming connections to loopback; verify actual listeners before attaching the ADB bridge.
    "$adb" -P 5038 start-server
    /usr/bin/sandbox-exec -p '(version 1) (allow default) (deny network-outbound) (deny network-inbound) (allow network-inbound (local ip "localhost:*")) (deny network-bind) (allow network-bind (local ip "localhost:*"))' \
      "$emulator" -avd "$name" -port "$port" -no-window -no-audio -no-snapshot -wipe-data -writable-system -no-boot-anim -memory 1536 -cores 2 -gpu swiftshader -no-metrics
    ;;
  bridge)
    # The only cross-environment channel is the AVD's local ADB port.
    # The remote Unix socket is not exposed on a VM network interface.
    sh "$project_root/tools/mobsf-lab.sh" isolate
    listeners=$(lsof -nP -iTCP:5555 -sTCP:LISTEN -Fn | sed -n 's/^n//p')
    printf '%s\n' "$listeners" | grep -qx '127.0.0.1:5555' || { printf '%s\n' 'Expected a loopback-only emulator ADB listener.' >&2; exit 1; }
    if printf '%s\n' "$listeners" | grep -Ev '^(127\.0\.0\.1|\[::1\]):5555$' | grep -q .; then exit 1; fi
    pid=$(docker --host "$docker_socket" inspect "$container" --format '{{.State.Pid}}')
    case "$pid" in ''|0|*[!0-9]*) exit 1;; esac
    ssh -F "$colima_ssh" -S "$control_socket" -M -fNT -o ControlPersist=no -o ExitOnForwardFailure=yes -o ServerAliveInterval=30 -o StreamLocalBindUnlink=no -R "$remote_socket:127.0.0.1:5555" "$ssh_host"
    trap 'ssh -F "$colima_ssh" -S "$control_socket" -O exit "$ssh_host" >/dev/null 2>&1 || true; colima ssh --profile "$profile" -- rm -f "$remote_socket" >/dev/null 2>&1 || true' EXIT HUP INT TERM
    # The relay runs in MobSF's network namespace and can reach only the VM Unix socket.
    colima ssh --profile "$profile" -- sudo nsenter -t "$pid" -n socat TCP4-LISTEN:15555,bind=127.0.0.1,reuseaddr,fork "UNIX-CONNECT:$remote_socket"
    ;;
  connect)
    docker --host "$docker_socket" exec "$container" adb connect 127.0.0.1:15555
    docker --host "$docker_socket" exec "$container" adb devices -l
    ;;
  verify)
    listeners=$(lsof -nP -iTCP:5555 -sTCP:LISTEN -Fn | sed -n 's/^n//p')
    printf '%s\n' "$listeners" | grep -qx '127.0.0.1:5555' || exit 1
    if printf '%s\n' "$listeners" | grep -Ev '^(127\.0\.0\.1|\[::1\]):5555$' | grep -q .; then exit 1; fi
    emulator_pid=$(lsof -nP -iTCP:5555 -sTCP:LISTEN -t)
    case "$emulator_pid" in ''|*[!0-9]*) exit 1;; esac
    all_listeners=$(lsof -nP -a -p "$emulator_pid" -iTCP -sTCP:LISTEN -Fn | sed -n 's/^n//p')
    if printf '%s\n' "$all_listeners" | grep -Ev '^(127\.0\.0\.1|\[::1\]):[0-9]+$' | grep -q .; then
      printf '%s\n' 'Emulator has a non-loopback listener; do not enable dynamic tests.' >&2; exit 1
    fi
    devices=$(docker --host "$docker_socket" exec "$container" adb devices | awk 'NR > 1 && NF { print $1 " " $2 }')
    [ "$devices" = '127.0.0.1:15555 device' ] || { printf '%s\n' 'Expected exactly one connected disposable emulator.' >&2; exit 1; }
    [ "$(docker --host "$docker_socket" exec "$container" adb -s 127.0.0.1:15555 shell getprop ro.kernel.qemu | tr -d '\r')" = 1 ] || exit 1
    [ "$(docker --host "$docker_socket" exec "$container" adb -s 127.0.0.1:15555 shell getprop ro.build.version.sdk | tr -d '\r')" = 30 ] || exit 1
    [ "$(docker --host "$docker_socket" exec "$container" adb -s 127.0.0.1:15555 shell getprop sys.boot_completed | tr -d '\r')" = 1 ] || exit 1
    # Probe the emulator's ordinary host-network path against an ephemeral local canary.
    python3 - "$docker_socket" "$container" <<'PYTHON'
import socket, subprocess, sys, threading
args=['docker','--host',sys.argv[1],'exec',sys.argv[2],'adb','-s','127.0.0.1:15555','shell']
help_result=subprocess.run(args+['toybox','nc','--help'],capture_output=True,timeout=10)
if b'usage: netcat' not in (help_result.stdout+help_result.stderr).lower() and b'usage: nc' not in (help_result.stdout+help_result.stderr).lower():
    raise SystemExit('Cannot verify guest network probe capability')
with socket.socket() as canary:
    canary.bind(('127.0.0.1',0));canary.listen(1);canary.settimeout(8)
    port=canary.getsockname()[1];reached=[]
    def observe():
        try:
            client,_=canary.accept();client.close();reached.append(True)
        except socket.timeout:pass
    probe=threading.Thread(target=observe);probe.start()
    try:
        subprocess.run(args+['toybox','nc','-w','2','10.0.2.2',str(port)],input=b'',capture_output=True,timeout=10)
    except subprocess.TimeoutExpired:pass
    probe.join()
    if reached:raise SystemExit('Guest reached host network; do not enable dynamic tests')
print('Guest could not reach the ephemeral loopback canary.')
PYTHON
    sh "$project_root/tools/mobsf-lab.sh" isolate
    printf '%s\n' 'Verified one booted Android 11 emulator, loopback listeners and blocked host-network probe.'
    ;;
  prepare-frida)
    sh "$0" verify
    # These are the exact official 17.23.3 files required by MobSF 4.7.2.
    binary="$lab_root/frida/frida-server-17.23.3-android-arm64"
    expected=8887fb3dc84222416e2cdde706a10037c920df01d7858025168739d926c2fe17
    [ -f "$binary" ] && [ "$(shasum -a 256 "$binary" | awk '{print $1}')" = "$expected" ] || { printf '%s\n' 'The verified offline Frida binary is required.' >&2; exit 1; }
    [ -z "$(docker --host "$docker_socket" exec "$container" adb -s 127.0.0.1:15555 shell pm list packages -3)" ] || exit 1
    node --env-file="$project_root/.env" --input-type=module -e '
      const url = process.env.MOBSF_API_URL;
      if (url !== "http://127.0.0.1:8000") throw new Error("Dedicated MobSF API required");
      const r = await fetch(url + "/api/v1/scans", { headers: { Authorization: process.env.MOBSF_API_KEY }, redirect: "error", signal: AbortSignal.timeout(10000) });
      if (!r.ok || (await r.json()).count !== 0) throw new Error("Clean MobSF session required");
    '
    remote_binary=/home/mobsf/.MobSF/downloads/frida-server-17.23.3-android-arm64
    remote_hash=$(docker --host "$docker_socket" exec "$container" sha256sum "$remote_binary" 2>/dev/null | awk '{print $1}')
    if [ "$remote_hash" != "$expected" ]; then
      docker --host "$docker_socket" cp "$binary" "$container:$remote_binary"
    fi
    [ "$(docker --host "$docker_socket" exec "$container" sha256sum "$remote_binary" | awk '{print $1}')" = "$expected" ] || exit 1
    # Use MobSF's own preparation routines on the fixed, verified test device.
    docker --host "$docker_socket" exec "$container" python manage.py shell -c 'from mobsf.DynamicAnalyzer.views.android.environment import Environment; env=Environment("127.0.0.1:15555"); assert env.connect_n_mount(); assert env.is_mobsfyied(env.get_android_version()) or env.mobsfy_init()'
    guest_binary=/data/local/tmp/mobsf/fd_server
    [ "$(docker --host "$docker_socket" exec "$container" adb -s 127.0.0.1:15555 shell sha256sum "$guest_binary" | awk '{print $1}')" = "$expected" ] || exit 1
    if ! docker --host "$docker_socket" exec "$container" adb -s 127.0.0.1:15555 shell pidof fd_server >/dev/null 2>&1; then
      # This exact Frida release aborts with the default preload optimization on this AVD.
      docker --host "$docker_socket" exec "$container" adb -s 127.0.0.1:15555 shell '/data/local/tmp/mobsf/fd_server --disable-preload --listen=127.0.0.1:27042 -D >/dev/null 2>&1 &'
    fi
    for attempt in 1 2 3 4 5; do
      if docker --host "$docker_socket" exec "$container" adb -s 127.0.0.1:15555 shell pidof fd_server >/dev/null 2>&1; then
        break
      fi
      sleep 1
    done
    docker --host "$docker_socket" exec "$container" adb -s 127.0.0.1:15555 shell pidof fd_server >/dev/null
    sockets=$(docker --host "$docker_socket" exec "$container" adb -s 127.0.0.1:15555 shell ss -ltn | awk '$1 == "LISTEN" && $4 ~ /:27042$/ {print $4}')
    [ "$sockets" = '127.0.0.1:27042' ] || exit 1
    printf '%s\n' 'Verified offline Frida runtime active on guest loopback.'
    ;;
  disconnect)
    docker --host "$docker_socket" exec "$container" adb disconnect 127.0.0.1:15555
    # Stop only relays created by this helper, never other VM services.
    colima ssh --profile "$profile" -- sh -c '
      for relay in $(pgrep -x socat || true); do
        case "$(ps -p "$relay" -o args=)" in
          "socat TCP4-LISTEN:15555,bind=127.0.0.1,reuseaddr,fork UNIX-CONNECT:/tmp/appsec-android-adb-"*.sock) sudo kill -TERM "$relay";;
        esac
      done
    '
    if ssh -F "$colima_ssh" -S "$control_socket" -O check "$ssh_host" >/dev/null 2>&1; then
      ssh -F "$colima_ssh" -S "$control_socket" -O exit "$ssh_host"
    fi
    ;;
  stop)
    # Stop only the disposable AVD started by this script.
    emulator_pid=$(lsof -nP -iTCP:5555 -sTCP:LISTEN -t | sort -u)
    case "$emulator_pid" in ''|*[!0-9]*) exit 1;; esac
    case "$(ps -p "$emulator_pid" -o command=)" in *"$ANDROID_HOME/emulator/"*"$name"*) kill -TERM "$emulator_pid";; *) printf '%s\n' 'Expected the dedicated AVD process.' >&2; exit 1;; esac
    ;;
  status)
    "$adb" -P 5038 devices -l
    ;;
  *) printf '%s\n' 'Usage: sh tools/android-lab.sh {create|start|bridge|connect|verify|prepare-frida|disconnect|stop|status}' >&2; exit 2;;
esac

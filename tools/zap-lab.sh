#!/bin/sh
# Manage only the dedicated local AppSec ZAP lab.
set -eu
project_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
profile=appsec-lab
colima_root="$HOME/.colima"
docker_socket="unix://$colima_root/$profile/docker.sock"
ssh_config="$colima_root/_lima/colima-$profile/ssh.config"
ssh_host="lima-colima-$profile"
control_socket="$project_root/data/zap-forward.sock"
case "${1:-status}" in
  forward)
    if ssh -F "$ssh_config" -S "$control_socket" -O check "$ssh_host" >/dev/null 2>&1; then
      printf '%s\n' 'ZAP loopback tunnel is already running.'
      exit 0
    fi
    internal=$(docker --host "$docker_socket" network inspect appsec-lab-isolated --format '{{.Internal}}')
    [ "$internal" = true ] || { printf '%s\n' 'The isolated network is required.' >&2; exit 1; }
    ip=$(docker --host "$docker_socket" inspect appsec-lab-zap --format '{{with index .NetworkSettings.Networks "appsec-lab-isolated"}}{{.IPAddress}}{{end}}')
    case "$ip" in ''|*[!0-9.]*) printf '%s\n' 'ZAP has no valid isolated network address.' >&2; exit 1;; esac
    mkdir -p "$project_root/data"
    ssh -F "$ssh_config" -S "$control_socket" -M -fNT -o ControlPersist=no -o ExitOnForwardFailure=yes -o ServerAliveInterval=30 -L "127.0.0.1:8090:$ip:8090" "$ssh_host"
    printf '%s\n' 'ZAP API tunnel ready at http://127.0.0.1:8090'
    ;;
  isolate)
    internal=$(docker --host "$docker_socket" network inspect appsec-lab-isolated --format '{{.Internal}}')
    networks=$(docker --host "$docker_socket" inspect appsec-lab-zap --format '{{len .NetworkSettings.Networks}}')
    ip=$(docker --host "$docker_socket" inspect appsec-lab-zap --format '{{with index .NetworkSettings.Networks "appsec-lab-isolated"}}{{.IPAddress}}{{end}}')
    pid=$(docker --host "$docker_socket" inspect appsec-lab-zap --format '{{.State.Pid}}')
    [ "$internal" = true ] && [ "$networks" = 1 ] && [ -n "$ip" ] || exit 1
    case "$pid" in ''|0|*[!0-9]*) exit 1;; esac
    for table in iptables ip6tables; do
      fw() { colima ssh --profile "$profile" -- sudo nsenter -t "$pid" -n "$table" "$@"; }
      if ! fw -S APPSEC_ZAP_EGRESS >/dev/null 2>&1; then
        fw -N APPSEC_ZAP_EGRESS
        fw -A APPSEC_ZAP_EGRESS -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
        if [ "$table" = iptables ]; then
          fw -A APPSEC_ZAP_EGRESS -d 127.0.0.1/32 -o lo -p tcp -m tcp --dport 9191 -j ACCEPT
        fi
        fw -A APPSEC_ZAP_EGRESS -j REJECT
      fi
      expected='-N APPSEC_ZAP_EGRESS
-A APPSEC_ZAP_EGRESS -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT'
      if [ "$table" = iptables ]; then
        expected="$expected
-A APPSEC_ZAP_EGRESS -d 127.0.0.1/32 -o lo -p tcp -m tcp --dport 9191 -j ACCEPT
-A APPSEC_ZAP_EGRESS -j REJECT --reject-with icmp-port-unreachable"
      else
        expected="$expected
-A APPSEC_ZAP_EGRESS -j REJECT --reject-with icmp6-port-unreachable"
      fi
      [ "$(fw -S APPSEC_ZAP_EGRESS)" = "$expected" ] || { printf '%s\n' 'Unexpected ZAP egress rules; recreate the disposable lab.' >&2; exit 1; }
      first=$(fw -S OUTPUT | awk '/^-A / {print; exit}')
      if [ "$first" != '-A OUTPUT -j APPSEC_ZAP_EGRESS' ]; then
        fw -I OUTPUT 1 -j APPSEC_ZAP_EGRESS
      fi
      [ "$(fw -S OUTPUT | awk '/^-A / {print; exit}')" = '-A OUTPUT -j APPSEC_ZAP_EGRESS' ] || exit 1
    done
    printf '%s\n' 'Dedicated ZAP egress limited to the local fixture on port 9191.'
    ;;
  close)
    ssh -F "$ssh_config" -S "$control_socket" -O exit "$ssh_host"
    ;;
  reset)
    # This explicitly resets the disposable lab session; saved platform reports are unaffected.
    ssh -F "$ssh_config" -S "$control_socket" -O check "$ssh_host" >/dev/null 2>&1
    node --env-file="$project_root/.env" --input-type=module -e '
      const url = process.env.ZAP_API_URL;
      const key = process.env.ZAP_API_KEY;
      if (url !== "http://127.0.0.1:8090" || !key) throw new Error("Dedicated ZAP configuration required");
      const response = await fetch(url + "/JSON/core/action/newSession/?name=&overwrite=false", {
        headers: { "X-ZAP-API-Key": key }, redirect: "error", signal: AbortSignal.timeout(15000)
      });
      if (!response.ok || (await response.json()).Result !== "OK") throw new Error("ZAP session reset failed");
      console.log("Created a fresh disposable ZAP session.");
    '
    ;;
  status)
    ssh -F "$ssh_config" -S "$control_socket" -O check "$ssh_host"
    ;;
  *)
    printf '%s\n' 'Usage: sh tools/zap-lab.sh {forward|isolate|close|reset|status}' >&2
    exit 2
    ;;
esac

#!/bin/sh
# Expose only the dedicated, outbound-blocked MobSF service on host loopback.
set -eu
project_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
profile=appsec-lab
colima_root="$HOME/.colima"
docker_socket="unix://$colima_root/$profile/docker.sock"
ssh_config="$colima_root/_lima/colima-$profile/ssh.config"
ssh_host="lima-colima-$profile"
control_socket="$project_root/data/mobsf-forward.sock"
container=appsec-lab-mobsf
network=appsec-lab-isolated

isolate() {
  internal=$(docker --host "$docker_socket" network inspect "$network" --format '{{.Internal}}')
  networks=$(docker --host "$docker_socket" inspect "$container" --format '{{len .NetworkSettings.Networks}}')
  ip=$(docker --host "$docker_socket" inspect "$container" --format '{{with index .NetworkSettings.Networks "appsec-lab-isolated"}}{{.IPAddress}}{{end}}')
  pid=$(docker --host "$docker_socket" inspect "$container" --format '{{.State.Pid}}')
  # A dedicated container must neither have host mounts nor publish service ports.
  containment=$(docker --host "$docker_socket" inspect "$container" --format '{{.HostConfig.Privileged}} {{len .Mounts}} {{.HostConfig.Memory}} {{.HostConfig.PidsLimit}} {{.HostConfig.NanoCpus}}')
  set -- $containment
  [ "$internal" = true ] && [ "$networks" = 1 ] && [ "$1" = false ] && [ "$2" = 0 ] && [ "$3" -gt 0 ] && [ "$4" -gt 0 ] && [ "$5" -gt 0 ] || exit 1
  [ -z "$(docker --host "$docker_socket" port "$container")" ] || exit 1
  case "$ip" in ''|*[!0-9.]*) exit 1;; esac
  case "$pid" in ''|0|*[!0-9]*) exit 1;; esac
  for table in iptables ip6tables; do
    fw() { colima ssh --profile "$profile" -- sudo nsenter -t "$pid" -n "$table" "$@"; }
    if ! fw -S APPSEC_MOBSF_EGRESS >/dev/null 2>&1; then
      fw -N APPSEC_MOBSF_EGRESS
      fw -A APPSEC_MOBSF_EGRESS -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
      fw -A APPSEC_MOBSF_EGRESS -o lo -j ACCEPT
      fw -A APPSEC_MOBSF_EGRESS -j REJECT
    fi
    case "$table" in iptables) reject=icmp-port-unreachable;; ip6tables) reject=icmp6-port-unreachable;; esac
    expected="-N APPSEC_MOBSF_EGRESS
-A APPSEC_MOBSF_EGRESS -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A APPSEC_MOBSF_EGRESS -o lo -j ACCEPT
-A APPSEC_MOBSF_EGRESS -j REJECT --reject-with $reject"
    [ "$(fw -S APPSEC_MOBSF_EGRESS)" = "$expected" ] || { printf '%s\n' 'Unexpected MobSF egress policy; recreate the disposable lab.' >&2; exit 1; }
    if [ "$(fw -S OUTPUT | awk '/^-A / {print; exit}')" != '-A OUTPUT -j APPSEC_MOBSF_EGRESS' ]; then
      fw -I OUTPUT 1 -j APPSEC_MOBSF_EGRESS
    fi
    [ "$(fw -S OUTPUT | awk '/^-A / {print; exit}')" = '-A OUTPUT -j APPSEC_MOBSF_EGRESS' ] || exit 1
  done
  printf '%s\n' 'Dedicated MobSF namespace blocks new non-loopback connections.'
}
case "${1:-status}" in
  isolate) isolate;;
  forward)
    isolate
    if ssh -F "$ssh_config" -S "$control_socket" -O check "$ssh_host" >/dev/null 2>&1; then
      printf '%s\n' 'MobSF loopback tunnel is already running.'
      exit 0
    fi
    mkdir -p "$project_root/data"
    ssh -F "$ssh_config" -S "$control_socket" -M -fNT -o ControlPersist=no -o ExitOnForwardFailure=yes -o ServerAliveInterval=30 -L "127.0.0.1:8000:$ip:8000" "$ssh_host"
    printf '%s\n' 'MobSF API tunnel ready at http://127.0.0.1:8000'
    ;;
  close) ssh -F "$ssh_config" -S "$control_socket" -O exit "$ssh_host";;
  status) ssh -F "$ssh_config" -S "$control_socket" -O check "$ssh_host";;
  *) printf '%s\n' 'Usage: sh tools/mobsf-lab.sh {forward|isolate|close|status}' >&2; exit 2;;
esac

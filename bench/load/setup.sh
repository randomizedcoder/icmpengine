#!/usr/bin/env bash
# Record the state of the hosts, then add the target ranges.
#
#   ./setup.sh               first time: snapshot, then routes
#   ./setup.sh --routes-only add the routes again (after a host restarts)

source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

if [[ "${1:-}" != "--routes-only" ]]; then
  [[ ! -d "$STATE" ]] || die "$STATE exists: a setup is already in place. Run teardown.sh first."
  mkdir -p "$STATE"
  for h in "${HOSTS[@]}"; do
    log "snapshot of $h"
    snapshot "$h" > "$STATE/snapshot-$h.txt"
    for s in rmem_default icmp_ratelimit icmp_ratemask; do
      key=net.ipv4.$s; [[ $s == rmem_default ]] && key=net.core.$s
      on "$h" "sysctl -n $key" > "$STATE/sysctl-$h-$s"
    done
  done
fi

log "adding routes"
add_routes

log "checking the target ranges"
on "$ENGINE" "
  for a in 10.20.0.1 10.20.255.255 10.30.0.1 10.30.255.255 10.22.0.1 fd20:20::1 fd20:20::ffff fd30:30::1 fd30:30::ffff; do
    ping -c 2 -W 1 -q \$a > /dev/null || { echo \"live target \$a does not answer\"; exit 1; }
  done
  for a in 10.21.0.1 fd21:21::1; do
    ! ping -c 1 -W 1 -q \$a > /dev/null || { echo \"dead target \$a answers\"; exit 1; }
  done
"
log "setup done"

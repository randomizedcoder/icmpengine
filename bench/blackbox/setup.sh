#!/usr/bin/env bash
# Record the state of the hosts, then add the target ranges.
#
#   ./setup.sh               first time: snapshot, then routes
#   ./setup.sh --routes-only add the routes again (after hp1 restarts)

source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

if [[ "${1:-}" != "--routes-only" ]]; then
  if [[ -d "$STATE" ]]; then
    die "$STATE exists: a setup is already in place. Run teardown.sh first."
  fi
  mkdir -p "$STATE"
  for h in "${HOSTS[@]}"; do
    log "snapshot of $h"
    snapshot "$h" > "$STATE/snapshot-$h.txt"
  done
fi

log "adding routes"
add_routes

log "checking one live and one dead target per family"
on "$EXPORTER" "
  ping -c 2 -W 1 -q 10.20.0.1      > /dev/null || { echo 'live IPv4 target does not answer'; exit 1; }
  ping -c 2 -W 1 -q 10.20.255.255  > /dev/null || { echo 'last live IPv4 target does not answer'; exit 1; }
  ping -c 2 -W 1 -q fd20:20::1     > /dev/null || { echo 'live IPv6 target does not answer'; exit 1; }
  ping -c 2 -W 1 -q fd20:20::ffff  > /dev/null || { echo 'last live IPv6 target does not answer'; exit 1; }
  ! ping -c 1 -W 1 -q 10.21.0.1    > /dev/null || { echo 'dead IPv4 target answers'; exit 1; }
  ! ping -c 1 -W 1 -q fd21:21::1   > /dev/null || { echo 'dead IPv6 target answers'; exit 1; }
"
log "setup done"

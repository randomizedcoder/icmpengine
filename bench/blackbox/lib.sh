#!/usr/bin/env bash
# Shared settings and helpers for the bench/blackbox scripts. Sourced, not run.
# See docs/blackbox-comparison.md for the test bed.

# shellcheck disable=SC2034  # the variables here are used by the scripts that source this file
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export HERE

# Roles.
EXPORTER="${EXPORTER:-hp1}"
RESPONDER="${RESPONDER:-hp2}"
DRIVER="${DRIVER:-hp3}"
HOSTS=("$EXPORTER" "$RESPONDER" "$DRIVER")

# The exporter reaches the targets through the responder, over their direct link.
RESPONDER_GW4="${RESPONDER_GW4:-10.10.12.2}"
RESPONDER_GW6="${RESPONDER_GW6:-fd10:10:12::2}"
# The responder's interface on that link; netem goes here, on the replies.
RESPONDER_IF="${RESPONDER_IF:-enp1s0f0np0}"
# The driver reaches the exporter over their own direct link.
EXPORTER_URL="${EXPORTER_URL:-http://10.10.13.1:9115}"

LIVE4="10.20.0.0/16"
DEAD4="10.21.0.0/16"
LIVE6="fd20:20::/64"
DEAD6="fd21:21::/64"

# Where binaries and run files live on the hosts. Not under /root or /tmp:
# the exporter runs as a dynamic user with a private /tmp.
REMOTE_DIR="/opt/bbcmp"
BIN="$HERE/bin"
STATE="$HERE/state"
PING_RANGE_DEFAULT="0 2147483647"

log() { printf '%s %s\n' "$(date +%H:%M:%S)" "$*" >&2; }
die() { log "error: $*"; exit 1; }

# on HOST COMMAND...: run a command as root on a host.
on() {
  local host="$1"; shift
  ssh -o BatchMode=yes -o ConnectTimeout=10 -o ServerAliveInterval=15 "root@$host" "$@"
}

# snapshot HOST: print the state the tests may change, in a stable form.
# Only the test links and lo: the management interface has DHCP and router
# advertisement state that changes by itself.
# Routes are sorted: their order changes from one boot to the next.
snapshot() {
  # shellcheck disable=SC2016  # expanded on the host
  on "$1" '
    echo "## addresses";   ip -br addr | grep -E "^(lo|enp1)" | awk "{\$2=\"\"; print}"
    echo "## routes";      ip route show | grep -v eno1 | sort || true
    echo "## routes6";     ip -6 route show | grep -v eno1 | sort || true
    echo "## local";       ip route show table local | grep -v eno1 | sort || true
    echo "## local6";      ip -6 route show table local | grep -v eno1 | sort || true
    echo "## qdisc";       tc qdisc show | grep enp1
    echo "## sysctl";      sysctl net.ipv4.ping_group_range net.core.rmem_max net.core.rmem_default net.core.netdev_max_backlog
    echo "## isolated";    cat /sys/devices/system/cpu/isolated
    echo "## units";       systemctl list-units --no-legend "bbcmp-*" | awk "{print \$1}"
  '
}

# add_routes: the target ranges. Safe to run again.
add_routes() {
  on "$RESPONDER" "
    ip route replace local $LIVE4 dev lo
    ip -6 route replace local $LIVE6 dev lo
  "
  on "$EXPORTER" "
    ip route replace $LIVE4 via $RESPONDER_GW4
    ip route replace $DEAD4 via $RESPONDER_GW4
    ip -6 route replace $LIVE6 via $RESPONDER_GW6
    ip -6 route replace $DEAD6 via $RESPONDER_GW6
  "
}

del_routes() {
  on "$RESPONDER" "
    ip route del local $LIVE4 dev lo 2>/dev/null || true
    ip -6 route del local $LIVE6 dev lo 2>/dev/null || true
  "
  on "$EXPORTER" "
    ip route del $LIVE4 2>/dev/null || true
    ip route del $DEAD4 2>/dev/null || true
    ip -6 route del $LIVE6 2>/dev/null || true
    ip -6 route del $DEAD6 2>/dev/null || true
  "
}

# reset_run: undo everything one run changes. Safe to run at any time.
reset_run() {
  on "$EXPORTER" "
    systemctl stop bbcmp-exporter bbcmp-collect 2>/dev/null || true
    systemctl reset-failed 'bbcmp-*' 2>/dev/null || true
    sysctl -q -w net.ipv4.ping_group_range='$PING_RANGE_DEFAULT'
  " || true
  on "$RESPONDER" "
    systemctl stop bbcmp-collect 2>/dev/null || true
    systemctl reset-failed 'bbcmp-*' 2>/dev/null || true
    tc qdisc del dev $RESPONDER_IF root 2>/dev/null || true
  " || true
  on "$DRIVER" "pkill -x bbcmp 2>/dev/null || true" || true
}

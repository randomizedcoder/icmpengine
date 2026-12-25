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
STATE="${STATE:-$HERE/state}"   # bench/load points this at its own state
PING_RANGE_DEFAULT="0 2147483647"

log() { printf '%s %s\n' "$(date +%H:%M:%S)" "$*" >&2; }
die() { log "error: $*"; exit 1; }

# on HOST COMMAND...: run a command as root on a host.
on() {
  local host="$1"; shift
  ssh -o BatchMode=yes -o ConnectTimeout=10 -o ServerAliveInterval=15 "root@$host" "$@"
}

# Packets a netem qdisc may hold. Far more than any row queues, so that
# netem never drops for lack of room.
NETEM_LIMIT="${NETEM_LIMIT:-100000}"

# netem_args DELAY_MS JITTER_MS LOSS_PCT: the options of one netem. Jitter is
# one standard deviation of a normal distribution; without "distribution" netem
# would take it as the half-width of a uniform one.
netem_args() {
  local args="limit $NETEM_LIMIT"
  (( $1 > 0 ))     && args+=" delay ${1}ms"
  (( $2 > 0 ))     && args+=" ${2}ms distribution normal"
  [[ "$3" != 0 ]]  && args+=" loss ${3}%"
  echo "$args"
}

# Only echo replies may go through a netem. The test links also carry the PTP
# messages that set the hosts' clocks, and netem times its delays by those
# clocks: with PTP delayed too, a clock is steered off, and the delays with it.
# So the root qdisc is always a prio, whose band 1:1 has no netem and takes
# everything that no nft rule sorts into another band (PTP, ARP, neighbour
# discovery). bench/load/lib.sh has the same functions.

# prio_tc IF BANDS: that root qdisc.
prio_tc() {
  echo "tc qdisc replace dev $1 root handle 1: prio bands $2 priomap 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0"
}

# replies_nft IF BAND4 BAND6: nft rules that send echo replies to the bands
# that the two expressions give. Feed them to "nft -f -".
replies_nft() {
  cat <<EOF
table inet bbcmp
delete table inet bbcmp
table inet bbcmp {
  chain replies {
    type filter hook postrouting priority filter; policy accept;
    oifname "$1" icmp type echo-reply meta priority set $2
    oifname "$1" icmpv6 type echo-reply meta priority set $3
  }
}
EOF
}

# netem_nft IF: all echo replies to the band of netem_tc.
netem_nft() { replies_nft "$1" 1:2 1:2; }

# netem_tc IF DELAY_MS JITTER_MS LOSS_PCT: the commands that put one netem on
# an interface's echo replies (with netem_nft), or nothing if there is nothing
# for it to do.
netem_tc() {
  local dev="$1"; shift
  [[ "$1" == 0 && "$3" == 0 ]] && return
  prio_tc "$dev" 2
  echo "tc qdisc add dev $dev parent 1:2 handle 20: netem $(netem_args "$@")"
}

# A mix gives each target one of several RTT bands (bbcmp matrix -mix NAME).
# nft sorts the echo replies into bands by the last three bits of their
# source address; a prio qdisc sends each band through its own netem.

# mix_nft MIX IF: print the nft rules. Feed them to "nft -f -".
mix_nft() {
  local mix="$1" dev="$2" map4="" map6="" band _rest
  while read -r band _rest; do
    map4+="${map4:+, }0.0.0.$band : 1:$((band + 2))"
    map6+="${map6:+, }::$band : 1:$((band + 2))"
  done < <("$BIN/bbcmp" matrix -mix "$mix")
  [[ -n "$map4" ]] || die "no mix $mix"
  replies_nft "$dev" "ip saddr & 0.0.0.7 map { $map4 }" "ip6 saddr & ::7 map { $map6 }"
}

# mix_tc MIX IF: print the tc commands. Feed them to a shell.
mix_tc() {
  local mix="$1" dev="$2" band delay jitter loss
  prio_tc "$dev" 9
  while read -r band delay jitter loss; do
    echo "tc qdisc add dev $dev parent 1:$((band + 2)) handle $((band + 2))0: netem $(netem_args "$delay" "$jitter" "$loss")"
  done < <("$BIN/bbcmp" matrix -mix "$mix")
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
    echo "## nft";         nft list tables | sort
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
    nft delete table inet bbcmp 2>/dev/null || true
  " || true
  on "$DRIVER" "pkill -x bbcmp 2>/dev/null || true" || true
}

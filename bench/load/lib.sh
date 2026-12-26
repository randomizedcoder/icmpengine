#!/usr/bin/env bash
# Shared settings and helpers for the bench/load scripts. Sourced, not run.
# See docs/engine-load.md for the test bed.

# shellcheck disable=SC2034  # the variables here are used by the scripts that source this file
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export HERE

# Roles: the engine host pings targets behind two responders, one per 25 GbE link.
ENGINE="${ENGINE:-hp1}"
RESPONDERS_ALL=(hp2 hp3)
HOSTS=("$ENGINE" "${RESPONDERS_ALL[@]}")

# Per responder: its address on the link to the engine host, and its
# interface on that link (netem goes there, on the replies).
declare -A GW4=([hp2]=10.10.12.2 [hp3]=10.10.13.3)
declare -A GW6=([hp2]=fd10:10:12::2 [hp3]=fd10:10:13::3)
declare -A RESP_IF=([hp2]=enp1s0f0np0 [hp3]=enp1s0f1np1)
# The engine host's two 25 GbE interfaces, for its NIC counters.
ENGINE_IFS="enp1s0f0np0,enp1s0f1np1"

# Target ranges; the same values as in matrix.go.
declare -A LIVE4=([hp2]=10.20.0.0/16 [hp3]=10.30.0.0/16)
declare -A LIVE6=([hp2]=fd20:20::/64 [hp3]=fd30:30::/64)
DEAD4="10.21.0.0/16"     # routed to hp2, which drops it
DEAD6="fd21:21::/64"
UNREACH4="10.22.0.0/16"  # local on hp2; nft rejects echo requests in the unreach rows

REMOTE_DIR="/opt/ieload"
BIN="$HERE/bin"
STATE="$HERE/state"
METRICS_PORT=9116

log() { printf '%s %s\n' "$(date +%H:%M:%S)" "$*" >&2; }
die() { log "error: $*"; exit 1; }

# on HOST COMMAND...: run a command as root on a host.
on() {
  local host="$1"; shift
  ssh -o BatchMode=yes -o ConnectTimeout=10 -o ServerAliveInterval=15 "root@$host" "$@"
}

# harness_commit: the last commit that changed the Go code of ieload or bbcmp,
# with -dirty if it has changed since.
harness_commit() {
  local paths=(':(glob)*.go' ':(glob)go.*' ':(glob)../blackbox/*.go' ../blackbox/go.mod) dirty=""
  [[ -z "$(git -C "$HERE" status --porcelain -- "${paths[@]}")" ]] || dirty="-dirty"
  echo "$(git -C "$HERE" log -1 --format=%h -- "${paths[@]}")$dirty"
}

# check_policy DIR NAME: fail unless the engine in DIR can be linked with this
# policy for its number of sockets. The linker ignores a variable that is not
# there, and the build would measure something else than its name says.
check_policy() {
  grep -qs '^var autoPolicy string' "$1/policy.go" || die "this engine has no policies to choose from"
  grep -q "case .*\"$2\"" "$1/policy.go" || die "this engine has no policy \"$2\""
}

# cycles_measure_s ON OFF CYCLES: the measured time of that many cycles of a burst
# and the light load after it, in seconds.
cycles_measure_s() {
  local n
  for n in "${1-}" "${2-}" "${3-}"; do
    [[ "$n" =~ ^[1-9][0-9]{0,5}$ ]] || die "BURST_ON_S=${1-} BURST_OFF_S=${2-} CYCLES=${3-}: want whole numbers above 0"
  done
  echo $(( ($1 + $2) * $3 ))
}

# Packets a netem queue holds: far more than are ever in one, so that it never
# drops at the tail. netemLimit in matrix.go is the same number.
NETEM_LIMIT="${NETEM_LIMIT:-100000}"

# netem_args DELAY_MS JITTER_MS LOSS_PCT [MORE]: the options of one netem.
# Jitter is one standard deviation of a normal distribution; without
# "distribution" netem would take it as the half-width of a uniform one.
netem_args() {
  local args="limit $NETEM_LIMIT"
  (( $1 > 0 ))     && args+=" delay ${1}ms"
  (( $2 > 0 ))     && args+=" ${2}ms distribution normal"
  [[ "$3" != 0 ]]  && args+=" loss ${3}%"
  [[ -n "${4:-}" ]] && args+=" $4"
  echo "$args"
}

# Only echo replies may go through a netem. The test links also carry the PTP
# messages that set the responders' clocks, and netem times its delays by those
# clocks: with PTP delayed too, a clock is steered off by several percent, and
# the delays with it. So the root qdisc is always a prio, whose band 1:1 has no
# netem and takes everything that no nft rule sorts into another band.

# prio_tc IF BANDS: that root qdisc.
prio_tc() {
  echo "tc qdisc replace dev $1 root handle 1: prio bands $2 priomap 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0"
}

# replies_nft IF BAND4 BAND6: nft rules that send echo replies to the bands
# that the two expressions give. Feed them to "nft -f -".
replies_nft() {
  cat <<NFT
table inet ieload-mix
delete table inet ieload-mix
table inet ieload-mix {
  chain replies {
    type filter hook postrouting priority filter; policy accept;
    oifname "$1" icmp type echo-reply meta priority set $2
    oifname "$1" icmpv6 type echo-reply meta priority set $3
  }
}
NFT
}

# netem_nft IF: all echo replies to the band of netem_tc.
netem_nft() { replies_nft "$1" 1:2 1:2; }

# netem_tc IF DELAY_MS JITTER_MS LOSS_PCT [MORE]: the commands that put one
# netem on an interface's echo replies (with netem_nft), or nothing if there is
# nothing for it to do.
netem_tc() {
  local dev="$1"; shift
  [[ "$1" == 0 && "$3" == 0 && -z "${4:-}" ]] && return
  prio_tc "$dev" 2
  echo "tc qdisc add dev $dev parent 1:2 handle 20: netem $(netem_args "$@")"
}

# mix_nft MIX IF: echo replies to the bands of mix_tc, by the last three bits
# of their source address.
mix_nft() {
  local mix="$1" dev="$2" map4="" map6="" band _rest
  while read -r band _rest; do
    map4+="${map4:+, }0.0.0.$band : 1:$((band + 2))"
    map6+="${map6:+, }::$band : 1:$((band + 2))"
  done < <("$BIN/ieload" matrix -mix "$mix")
  [[ -n "$map4" ]] || die "no mix $mix"
  replies_nft "$dev" "ip saddr & 0.0.0.7 map { $map4 }" "ip6 saddr & ::7 map { $map6 }"
}

# mix_tc MIX IF: one netem per band of the mix.
mix_tc() {
  local mix="$1" dev="$2" band delay jitter loss
  prio_tc "$dev" 9
  while read -r band delay jitter loss; do
    echo "tc qdisc add dev $dev parent 1:$((band + 2)) handle $((band + 2))0: netem $(netem_args "$delay" "$jitter" "$loss")"
  done < <("$BIN/ieload" matrix -mix "$mix")
}

# nft_unreach: answer every echo request to UNREACH4 with host unreachable.
nft_unreach() {
  cat <<NFT
table inet ieload-unreach
delete table inet ieload-unreach
table inet ieload-unreach {
  chain in {
    type filter hook input priority filter; policy accept;
    ip daddr $UNREACH4 icmp type echo-request reject with icmp type host-unreachable
  }
}
NFT
}

# snapshot HOST: the state the tests may change, in a stable form. Only the
# test links and lo: the management interface changes by itself.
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
    echo "## sysctl";      sysctl net.ipv4.ping_group_range net.core.rmem_default net.core.rmem_max net.ipv4.icmp_ratelimit net.ipv4.icmp_ratemask
    echo "## isolated";    cat /sys/devices/system/cpu/isolated
    echo "## units";       systemctl list-units --no-legend "ieload*" | awk "{print \$1}"
  '
}

# saved HOST SYSCTL: the value recorded by setup.sh.
saved() { cat "$STATE/sysctl-$1-$2"; }

add_routes() {
  local h
  for h in "${RESPONDERS_ALL[@]}"; do
    on "$h" "
      ip route replace local ${LIVE4[$h]} dev lo
      ip -6 route replace local ${LIVE6[$h]} dev lo
    "
  done
  on hp2 "ip route replace local $UNREACH4 dev lo"
  on "$ENGINE" "
    ip route replace ${LIVE4[hp2]} via ${GW4[hp2]}
    ip route replace ${LIVE4[hp3]} via ${GW4[hp3]}
    ip route replace $DEAD4 via ${GW4[hp2]}
    ip route replace $UNREACH4 via ${GW4[hp2]}
    ip -6 route replace ${LIVE6[hp2]} via ${GW6[hp2]}
    ip -6 route replace ${LIVE6[hp3]} via ${GW6[hp3]}
    ip -6 route replace $DEAD6 via ${GW6[hp2]}
  "
}

del_routes() {
  local h
  for h in "${RESPONDERS_ALL[@]}"; do
    on "$h" "
      ip route del local ${LIVE4[$h]} dev lo 2>/dev/null || true
      ip -6 route del local ${LIVE6[$h]} dev lo 2>/dev/null || true
    "
  done
  on hp2 "ip route del local $UNREACH4 dev lo 2>/dev/null || true"
  on "$ENGINE" "
    for r in ${LIVE4[hp2]} ${LIVE4[hp3]} $DEAD4 $UNREACH4; do ip route del \$r 2>/dev/null || true; done
    for r in ${LIVE6[hp2]} ${LIVE6[hp3]} $DEAD6; do ip -6 route del \$r 2>/dev/null || true; done
  "
}

# reset_run: undo everything one run changes. Safe to run at any time.
reset_run() {
  local h
  on "$ENGINE" "
    systemctl stop ieload ieload-collect ieload-rxq 2>/dev/null || true
    systemctl reset-failed 'ieload*' 2>/dev/null || true
    sysctl -q -w net.core.rmem_default=$(saved "$ENGINE" rmem_default)
  " || true
  for h in "${RESPONDERS_ALL[@]}"; do
    on "$h" "
      systemctl stop ieload-collect ieload-gone.timer ieload-back.timer 2>/dev/null || true
      systemctl reset-failed 'ieload*' 2>/dev/null || true
      tc qdisc del dev ${RESP_IF[$h]} root 2>/dev/null || true
      nft delete table inet ieload-mix 2>/dev/null || true
      nft delete table inet ieload-unreach 2>/dev/null || true
      sysctl -q -w net.ipv4.icmp_ratelimit=$(saved "$h" icmp_ratelimit) net.ipv4.icmp_ratemask=$(saved "$h" icmp_ratemask)
      ip route replace local ${LIVE4[$h]} dev lo
    " || true
  done
}

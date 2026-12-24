#!/usr/bin/env bash
# Z0, responder capacity: send echo requests from the engine host with
# trafgen (not the engine) and count what each responder answers. Run after
# setup.sh, which adds the target ranges.
#
#   ./z0.sh                          both responders, the default rates
#   RESPONDERS="hp2" RATES="200kpps max" SECONDS_EACH=10 ./z0.sh
#
# One line per responder and rate: offered and sent rate, what the responder
# received and answered, what came back to the engine host's NIC, the
# responder's NIC drops and its busiest CPU's softirq share. "max" sends as
# fast as trafgen can.

source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

read -r -a RESPONDERS <<< "${RESPONDERS:-${RESPONDERS_ALL[*]}}"
read -r -a RATES <<< "${RATES:-100kpps 200kpps 400kpps 800kpps max}"
SECONDS_EACH="${SECONDS_EACH:-10}"
CPUS="${CPUS:-}"   # trafgen -P; empty: trafgen's default, one process per CPU

# counters HOST IF: "name value" lines for the counters Z0 compares.
counters() {
  # shellcheck disable=SC2016  # expanded on the host
  on "$1" "
    awk '/^Icmp: [A-Z]/ {for (i = 2; i <= NF; i++) k[i] = \$i; next}
      /^Icmp: [0-9]/ {for (i = 2; i <= NF; i++) if (k[i] == \"InEchos\" || k[i] == \"OutEchoReps\") print k[i], \$i}' /proc/net/snmp
    ethtool -S $2 | awk -F: '{gsub(/ /, \"\", \$1); gsub(/ /, \"\", \$2)}
      \$1 ~ /^(rx_packets_phy|tx_packets_phy|rx_out_of_buffer|rx_discards_phy)\$/ {print \$1, \$2}'
    awk '/^cpu[0-9]/ {print \$1, \$8}' /proc/stat
  "
}

# delta BEFORE AFTER NAME: the change in one counter.
delta() {
  local a b
  a=$(awk -v k="$3" '$1 == k {print $2}' <<< "$1")
  b=$(awk -v k="$3" '$1 == k {print $2}' <<< "$2")
  echo $(( ${b:-0} - ${a:-0} ))
}

# softirq_max BEFORE AFTER SECONDS: the highest softirq share of one CPU, in %.
softirq_max() {
  join <(grep '^cpu' <<< "$1" | sort) <(grep '^cpu' <<< "$2" | sort) |
    awk -v s="$3" -v hz="$(getconf CLK_TCK)" '{p = ($3 - $2) / hz / s * 100; if (p > m) m = p} END {printf "%.0f", m}'
}

# config SRC_MAC DST_MAC SRC_IP PREFIX16: a trafgen config for echo requests
# of the engine's default size (56 bytes of data) to random addresses in a /16.
config() {
  local smac="0x${1//:/, 0x}" dmac="0x${2//:/, 0x}" sip="${3//./, }" net="${4%.*.*}"
  cat <<CFG
{
  $dmac, $smac, c16(0x0800),
  0x45, 0x00, c16(84), drnd(2), c16(0x4000), 64, 1, csumip(14, 33),
  $sip,
  ${net//./, }, drnd(), drnd(),
  8, 0, csumicmp(34, 97), drnd(2), drnd(2),
  fill(0x00, 56)
}
CFG
}

TRAFGEN=$(on "$ENGINE" "nix shell nixpkgs#netsniff-ng -c sh -c 'command -v trafgen'")
[[ -n "$TRAFGEN" ]] || die "no trafgen on $ENGINE"

printf '%-4s %-8s %10s %10s %10s %10s %10s %8s %8s\n' \
  host rate sent/s in/s answer/s back/s missing nicdrop softirq%
for h in "${RESPONDERS[@]}"; do
  gw="${GW4[$h]}" rif="${RESP_IF[$h]}"
  eif=$(on "$ENGINE" "ip -o route get $gw" | awk '{for (i = 1; i < NF; i++) if ($i == "dev") print $(i + 1)}')
  sip=$(on "$ENGINE" "ip -o route get $gw" | awk '{for (i = 1; i < NF; i++) if ($i == "src") print $(i + 1)}')
  smac=$(on "$ENGINE" "cat /sys/class/net/$eif/address")
  dmac=$(on "$h" "cat /sys/class/net/$rif/address")
  [[ -n "$eif" && -n "$sip" && -n "$smac" && -n "$dmac" ]] || die "no path from $ENGINE to $h"
  cfg="$(config "$smac" "$dmac" "$sip" "${LIVE4[$h]%/*}")"
  for rate in "${RATES[@]}"; do
    args=(--dev "$eif" --in - -C -Q)   # -Q: leave the NIC's IRQ affinity alone
    [[ "$rate" == max ]] || args+=(--rate "$rate")
    [[ -z "$CPUS" ]] || args+=(--cpus "$CPUS")
    r0=$(counters "$h" "$rif"); e0=$(counters "$ENGINE" "$eif")
    on "$ENGINE" "timeout -s INT $SECONDS_EACH $TRAFGEN ${args[*]} > /dev/null 2>&1 || true" <<< "$cfg"
    sleep 1   # let the last replies land
    r1=$(counters "$h" "$rif"); e1=$(counters "$ENGINE" "$eif")
    sent=$(delta "$e0" "$e1" tx_packets_phy)
    in=$(delta "$r0" "$r1" InEchos)
    ans=$(delta "$r0" "$r1" OutEchoReps)
    back=$(delta "$e0" "$e1" rx_packets_phy)
    drop=$(( $(delta "$r0" "$r1" rx_out_of_buffer) + $(delta "$r0" "$r1" rx_discards_phy) ))
    printf '%-4s %-8s %10d %10d %10d %10d %10d %8d %8s\n' "$h" "$rate" \
      $(( sent / SECONDS_EACH )) $(( in / SECONDS_EACH )) $(( ans / SECONDS_EACH )) $(( back / SECONDS_EACH )) \
      $(( sent - ans )) "$drop" "$(softirq_max "$r0" "$r1" "$SECONDS_EACH")"
  done
done

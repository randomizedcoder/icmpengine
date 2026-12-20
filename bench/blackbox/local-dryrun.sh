#!/usr/bin/env bash
# Run the whole tool chain on this machine, in a private network namespace:
# exporter, driver, collector and report, for all three variants. No lab
# hosts are needed and nothing outside the namespace changes.
#
#   BLACKBOX_DIR=~/src/blackbox_exporter ./local-dryrun.sh
#
# It also shows that a "local" route answers echo for a whole range.

source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

if [[ "${1:-}" != "--inside" ]]; then
  NO_COPY=1 "$HERE/build.sh"
  out="$(mktemp -d)"
  unshare -Urn "$0" --inside "$out"
  "$BIN/bbcmp" report -dir "$out" -summary "$out/summary.md"
  cat "$out/summary.md"
  rm -rf "$out"
  exit 0
fi

out="$2"
ip link set lo up
ip route add local "$LIVE4" dev lo
ip -6 route add local "$LIVE6" dev lo
# Dead targets: a dummy interface takes the packets and drops them.
ip link add dead0 type dummy
ip link set dead0 up
ip addr add 10.21.255.254/16 dev dead0
ip -6 addr add fd21:21::ffff:ffff:ffff:fffe/64 dev dead0 nodad

# Only group 0 exists in this user namespace, so the usual wide range is refused.
open="0 0"

pids=()
cleanup() { kill "${pids[@]}" 2>/dev/null || true; }
trap cleanup EXIT

# N-R goes first: a new namespace starts with ping sockets closed ("1 0"),
# and that value cannot be written back here once it has been opened.
for variant in N-R N-U E; do
  for family in 4 6; do
    case "$variant" in
      N-U) impl=native ;;
      N-R) impl=native ;;
      E)   impl=icmpengine ;;
    esac
    [[ "$variant" == N-R ]] || sysctl -q -w net.ipv4.ping_group_range="$open"
    if [[ "$family" == 6 ]]; then live="$LIVE6"; dead="$DEAD6"; else live="$LIVE4"; dead="$DEAD4"; fi
    dir="$out/DRY$family/$variant/1"
    mkdir -p "$dir"
    printf 'modules:\n  icmp:\n    prober: icmp\n    icmp:\n      implementation: %s\n      preferred_ip_protocol: ip%s\n      ip_protocol_fallback: false\n' \
      "$impl" "$family" > "$dir/blackbox.yml"
    "$BIN/blackbox_exporter" --config.file="$dir/blackbox.yml" --web.listen-address=127.0.0.1:9115 --log.level=warn \
      > "$dir/exporter.log" 2>&1 &
    exporter=$!
    pids+=("$exporter")
    for _ in $(seq 50); do curl -sf -o /dev/null http://127.0.0.1:9115/-/healthy && break; sleep 0.1; done
    "$BIN/bbcmp" collect -pid "$exporter" -metrics http://127.0.0.1:9115/metrics -period 200ms -out "$dir/collect-hp1.jsonl" &
    c1=$!
    "$BIN/bbcmp" collect -period 200ms -out "$dir/collect-hp2.jsonl" &
    c2=$!
    pids+=("$c1" "$c2")
    "$BIN/bbcmp" drive -url http://127.0.0.1:9115 -live "$live" -dead "$dead" -targets 2000 -dead-pct 10 \
      -interval 2s -warmup 1s -measure 4s -timeout 2s -summary "$dir/drive-summary.json"
    kill "$exporter" "$c1" "$c2"
    wait "$exporter" "$c1" "$c2" 2>/dev/null || true
    {
      echo "ROW=DRY$family"; echo "VARIANT=$variant"; echo "RUN=1"; echo "TARGETS=2000"; echo "INTERVAL_S=2"
      echo "FAMILY=$family"; echo "DEAD_PCT=10"; echo "CPUS=$(nproc)"
      cat "$BIN/build.env"
    } > "$dir/params.env"
  done
done

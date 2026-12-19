# pgo: a loopback load for profile-guided optimisation.
#
#   pgo-profile [--output FILE] [--targets N] [--rate R] [--duration D]
#               [--runs N] [--dry-run]
#   pgo-compare [--output DIR] [--targets N] [--rate R] [--duration D]
#               [--count N] [--dry-run]
#
# Both ping N loopback addresses (127.1.0.0 upward, and ::1 as the last when
# N > 1) R times a second each for D seconds with the icmpengine CLI. Nothing
# leaves the host: all of 127.0.0.0/8 answers on Linux.
#
#   pgo-profile  runs the build without PGO under `--pprof cpu`, --runs times,
#                and merges the CPU profiles into FILE (default
#                cmd/icmpengine/default.pgo, where `go build` looks).
#   pgo-compare  runs the builds without and with PGO alternately, --count
#                times each, and writes their CPU time per packet in Go
#                benchmark format to DIR/nopgo.txt and DIR/pgo.txt, with
#                benchstat's comparison in DIR/benchstat.txt.
#
# --dry-run checks the arguments, prints the plan and the targets, and stops.
#
# MODE (profile or compare), NOPGO_BIN and PGO_BIN come from the Nix wrapper.
set -euo pipefail

self=pgo-$MODE
if [ "$MODE" = profile ]; then
  usage_text="usage: $self [--output FILE] [--targets N] [--rate R] [--duration D] [--runs N] [--dry-run]"
  output=cmd/icmpengine/default.pgo duration=60 repeat=3 repeat_flag=--runs
else
  usage_text="usage: $self [--output DIR] [--targets N] [--rate R] [--duration D] [--count N] [--dry-run]"
  output="" duration=30 repeat=10 repeat_flag=--count
fi
usage() {
  echo "$usage_text" >&2
  exit 2
}
bad() {
  echo "$self: $1" >&2
  exit 2
}

targets=2000 rate=10 dry=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    --output | --targets | --rate | --duration | "$repeat_flag")
      [ "$#" -ge 2 ] || { echo "$self: $1 needs a value" >&2; usage; }
      case "$1" in
        --output) output=$2 ;;
        --targets) targets=$2 ;;
        --rate) rate=$2 ;;
        --duration) duration=${2%s} ;;
        *) repeat=$2 ;;
      esac
      shift 2
      ;;
    --dry-run)
      dry=1
      shift
      ;;
    *)
      [ "$1" = --help ] || echo "$self: unknown argument: $1" >&2
      usage
      ;;
  esac
done

positive='^[1-9][0-9]*$'
[[ $targets =~ $positive ]] || bad "--targets must be a positive integer, not '$targets'"
[[ $rate =~ $positive ]] || bad "--rate must be a positive integer (packets a second for each target), not '$rate'"
[[ $duration =~ $positive ]] || bad "--duration must be whole seconds (60 or 60s), not '$duration'"
[[ $repeat =~ $positive ]] || bad "$repeat_flag must be a positive integer, not '$repeat'"
# 127.1.0.0/16, and ::1.
[ "$targets" -le 65537 ] || bad "--targets is at most 65537"
[ "$rate" -le 1000000 ] || bad "--rate is at most 1000000"
count=$((rate * duration))
# The ICMP sequence is 16 bits, so one Ping sends at most 65535 packets.
[ "$count" -le 65535 ] || bad "--rate x --duration is $count packets for each target; the most is 65535"

interval_us=$((1000000 / rate))
if [ $((interval_us % 1000)) -eq 0 ]; then
  interval=$((interval_us / 1000))ms
else
  interval=${interval_us}us
fi

# The targets, one a line: 127.1.0.0 upward, the last one ::1.
target_list() {
  local i
  for ((i = 0; i < targets; i++)); do
    if [ "$i" -gt 0 ] && [ "$i" -eq $((targets - 1)) ]; then
      echo ::1
    else
      echo "127.1.$((i >> 8)).$((i & 255))"
    fi
  done
}

if [ "$dry" = 1 ]; then
  echo "$self: targets=$targets count=$count interval=$interval duration=${duration}s ${repeat_flag#--}=$repeat output=${output:-pgo-<UTC time>}"
  target_list | sed 's/^/target /'
  exit 0
fi

# Ping sockets are open to the groups in this range; "1 0" is nobody.
read -r gid_low gid_high </proc/sys/net/ipv4/ping_group_range
gid=$(id -g)
if [ "$gid" -lt "$gid_low" ] || [ "$gid" -gt "$gid_high" ]; then
  echo "$self: net.ipv4.ping_group_range is '$gid_low $gid_high', which excludes your group $gid;" >&2
  echo "  sudo sysctl -w net.ipv4.ping_group_range='0 2147483647'" >&2
  exit 1
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
dest=$(target_list | paste -sd, -)
packets=$((targets * count))

# run_load BIN DIR [extra CLI arguments]: one load run in DIR. Leaves
# DIR/time.txt (user and system seconds) and fails when more than
# 1% of the packets went unanswered, which would make the run a different
# workload.
run_load() {
  local bin=$1 dir=$2
  shift 2
  mkdir -p "$dir"
  (
    cd "$dir"
    command time -o time.txt -f '%U %S' "$bin" \
      --dest "$dest" --count "$count" --interval "$interval" \
      --promBind 127.0.0.1:0 --log error "$@" >results.txt 2>stderr.txt
  ) || { echo "$self: $bin failed:" >&2; tail -n 20 "$dir/stderr.txt" >&2; exit 1; }
  local answered
  answered=$(sed -n 's/.* success=\([0-9]*\) .*/\1/p' "$dir/results.txt" | paste -sd+ - | bc)
  if [ "${answered:-0}" -lt $((packets * 99 / 100)) ]; then
    echo "$self: only ${answered:-0} of $packets packets were answered" >&2
    exit 1
  fi
  echo "$answered" >"$dir/answered.txt"
}

if [ "$MODE" = profile ]; then
  mkdir -p "$(dirname "$output")"
  for ((r = 1; r <= repeat; r++)); do
    echo "$self: run $r of $repeat: $targets targets x $count packets every $interval"
    run_load "$NOPGO_BIN" "$work/run$r" --pprof cpu
    [ -s "$work/run$r/cpu.pprof" ] || { echo "$self: run $r wrote no cpu.pprof" >&2; exit 1; }
  done
  go tool pprof -proto "$work"/run*/cpu.pprof >"$work/merged.pgo" 2>/dev/null
  cp "$work/merged.pgo" "$output"
  echo "$self: wrote $output ($(stat -c %s "$output") bytes)"
  go tool pprof -top -nodecount=15 "$NOPGO_BIN" "$output" 2>/dev/null
  exit 0
fi

output=${output:-pgo-$(date -u +%Y%m%dT%H%M%SZ)}
mkdir -p "$output"
output=$(realpath "$output")
: >"$output/nopgo.txt"
: >"$output/pgo.txt"
{
  echo "cpu=$(grep -m1 'model name' /proc/cpuinfo 2>/dev/null | cut -d: -f2- | xargs || true)"
  echo "targets=$targets count=$count interval=$interval runs=$repeat"
  echo "nopgo=$NOPGO_BIN"
  echo "pgo=$PGO_BIN"
} >"$output/manifest.txt"

# One benchmark line from a run's time.txt: CPU nanoseconds for each packet.
record() {
  local dir=$1 file=$2 user sys
  read -r user sys <"$dir/time.txt"
  printf 'BenchmarkLoopbackLoad %d %s user-ns/packet %s sys-ns/packet %s cpu-ns/packet\n' "$packets" \
    "$(echo "scale=1; $user * 1000000000 / $packets" | bc)" \
    "$(echo "scale=1; $sys * 1000000000 / $packets" | bc)" \
    "$(echo "scale=1; ($user + $sys) * 1000000000 / $packets" | bc)" | tee -a "$file"
}

for ((r = 1; r <= repeat; r++)); do
  # Alternate which build goes first, so neither always runs on a warmer host.
  if [ $((r % 2)) -eq 1 ]; then order="nopgo pgo"; else order="pgo nopgo"; fi
  for build in $order; do
    if [ "$build" = pgo ]; then bin=$PGO_BIN; else bin=$NOPGO_BIN; fi
    echo -n "$self: run $r of $repeat, $build: "
    run_load "$bin" "$work/$build$r"
    record "$work/$build$r" "$output/$build.txt"
  done
done
(cd "$output" && benchstat nopgo.txt pgo.txt) | tee "$output/benchstat.txt"
echo "$self: results in $output"

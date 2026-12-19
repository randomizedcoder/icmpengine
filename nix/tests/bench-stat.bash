# bench-stat: the Go benchmarks as evidence that can be compared.
#
#   bench-stat [--output DIR] [--bench REGEX] [--count N] [--benchtime T]
#              [--baseline FILE|DIR] [--pgo FILE|off] [--no-profile]
#
# Writes to DIR (default ./bench-<UTC time>):
#   bench.txt      raw `go test -bench` output, N runs of each benchmark
#   benchstat.txt  benchstat's summary; against --baseline, with a "vs base"
#                  column (a bench.txt, or a directory holding one)
#   cpu.pprof, mem.pprof, cpu-top.txt, heap-top.txt   unless --no-profile
#   manifest.txt   Go version, CPU and the arguments
#
# --pgo builds the benchmarks with that profile (`go test -pgo`), or without
# any; a library's test binary gets none by default. Compare the two to see
# what cmd/icmpengine/default.pgo does to the benchmarks.
#
# SOURCE is the vendored tree to run from; the Nix wrapper sets it.
set -euo pipefail

usage() {
  echo 'usage: bench-stat [--output DIR] [--bench REGEX] [--count N] [--benchtime T] [--baseline FILE|DIR] [--pgo FILE|off] [--no-profile]' >&2
  exit 2
}

output="" bench="." count=10 benchtime="" baseline="" pgo="" profile=1
while [ "$#" -gt 0 ]; do
  case "$1" in
    --output | --bench | --count | --benchtime | --baseline | --pgo)
      [ "$#" -ge 2 ] || { echo "bench-stat: $1 needs a value" >&2; usage; }
      case "$1" in
        --output) output=$2 ;;
        --bench) bench=$2 ;;
        --count) count=$2 ;;
        --benchtime) benchtime=$2 ;;
        --baseline) baseline=$2 ;;
        --pgo) pgo=$2 ;;
      esac
      shift 2
      ;;
    --no-profile)
      profile=0
      shift
      ;;
    *)
      [ "$1" = --help ] || echo "bench-stat: unknown argument: $1" >&2
      usage
      ;;
  esac
done

if ! [[ $count =~ ^[1-9][0-9]*$ ]]; then
  echo "bench-stat: --count must be a positive integer, not '$count'" >&2
  exit 2
fi
if [ -n "$baseline" ]; then
  [ -d "$baseline" ] && baseline=$baseline/bench.txt
  if ! [ -s "$baseline" ]; then
    echo "bench-stat: no baseline benchmark output at $baseline" >&2
    exit 2
  fi
  baseline=$(realpath "$baseline")
fi
if [ -n "$pgo" ] && [ "$pgo" != off ]; then
  if ! [ -s "$pgo" ]; then
    echo "bench-stat: no profile at $pgo" >&2
    exit 2
  fi
  pgo=$(realpath "$pgo")
fi

output=${output:-bench-$(date -u +%Y%m%dT%H%M%SZ)}
mkdir -p "$output"
output=$(realpath "$output")

workdir=$(mktemp -d)
trap 'chmod -R +w "$workdir" && rm -rf "$workdir"' EXIT
cp -r "$SOURCE"/. "$workdir"
chmod -R +w "$workdir"
cd "$workdir"
export CGO_ENABLED=0 GOFLAGS=-mod=vendor GOTOOLCHAIN=local

args=(-run '^$' -bench "$bench" -benchmem -count "$count")
[ -z "$benchtime" ] || args+=(-benchtime "$benchtime")
[ -z "$pgo" ] || args+=("-pgo=$pgo")
if [ "$profile" = 1 ]; then
  args+=(-cpuprofile "$output/cpu.pprof" -memprofile "$output/mem.pprof" -o "$output/icmpengine.test")
fi
{
  echo "go=$(go env GOVERSION)"
  echo "cpu=$(grep -m1 'model name' /proc/cpuinfo 2>/dev/null | cut -d: -f2- | xargs || true)"
  echo "bench=$bench count=$count benchtime=${benchtime:-default} baseline=${baseline:-none} pgo=${pgo:-unset}"
} >"$output/manifest.txt"

go test "${args[@]}" . | tee "$output/bench.txt"
if ! grep -q '^Benchmark' "$output/bench.txt"; then
  echo "bench-stat: no benchmark matched '$bench'" >&2
  exit 1
fi

if [ -n "$baseline" ]; then
  benchstat "$baseline" "$output/bench.txt" >"$output/benchstat.txt"
else
  benchstat "$output/bench.txt" >"$output/benchstat.txt"
fi
if [ "$profile" = 1 ]; then
  go tool pprof -top -nodecount=40 "$output/icmpengine.test" "$output/cpu.pprof" >"$output/cpu-top.txt" 2>/dev/null
  go tool pprof -top -nodecount=40 -sample_index=alloc_space "$output/icmpengine.test" "$output/mem.pprof" >"$output/heap-top.txt" 2>/dev/null
  rm -f "$output/icmpengine.test"
fi
echo "bench-stat: results in $output"

#!/usr/bin/env bash
# Compare the engine's Go benchmarks at two commits on the engine host, which
# is idle between experiments and is the machine the results are for.
#
#   ./microbench.sh OLD NEW [REGEX]     commits, or "." for the working tree
#   ./microbench.sh OLD OLD             how much two equal builds differ
#
# COUNT runs of each (default 10), taking turns so that drift does not line up
# with one of them. CPUS (default 8) is go test's -cpu; the benchmarks of the
# lock want CPUS=1,4,8. The raw output and benchstat's comparison go to
# $OUT, by default results/microbench/<date>-OLD-NEW. Needs benchstat.

source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

[[ $# -ge 2 && $# -le 3 ]] || die "usage: microbench.sh OLD NEW [REGEX]"
OLD="$1"; NEW="$2"
REGEX="${3:-^Benchmark(SendRegister|HandleReply|HandleBatch|PingShort|ExpirerWake)$}"
COUNT="${COUNT:-10}"; CPUS="${CPUS:-8}"; BENCHTIME="${BENCHTIME:-1s}"
[[ "$COUNT" =~ ^[1-9][0-9]*$ ]] || die "COUNT must be a number, got \"$COUNT\""
command -v benchstat >/dev/null || die "no benchstat (nix shell nixpkgs#goperf)"

tmp="$(mktemp -d)"
cleanup() {
  local side
  for side in old new; do
    git -C "$HERE" worktree remove --force "$tmp/$side" 2>/dev/null || true
  done
  rm -rf "$tmp"
}
trap cleanup EXIT
name() { if [[ "$1" == . ]]; then echo worktree; else git -C "$HERE" rev-parse --short "$1^{commit}"; fi; }
OUT="${OUT:-$HERE/results/microbench/$(date +%F)-$(name "$OLD")-$(name "$NEW")}"
mkdir -p "$OUT"

build() { # REF SIDE
  local src="$HERE/../.."
  if [[ "$1" != . ]]; then
    git -C "$HERE" worktree add -q --detach "$tmp/$2" "$1"
    src="$tmp/$2"
  fi
  log "building $2: $(name "$1")"
  (cd "$src" && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go test -c -o "$tmp/$2.test" .)
}
build "$OLD" old
build "$NEW" new

on "$ENGINE" "mkdir -p $REMOTE_DIR/micro"
rsync -a --chown=root:root --chmod=F755 -e "ssh -o BatchMode=yes" "$tmp/old.test" "$tmp/new.test" "root@$ENGINE:$REMOTE_DIR/micro/"
: > "$OUT/old.txt"; : > "$OUT/new.txt"
for ((i = 1; i <= COUNT; i++)); do
  log "run $i of $COUNT"
  for side in old new; do
    on "$ENGINE" "cd $REMOTE_DIR/micro && ./$side.test -test.run '^\$' -test.bench '$REGEX' -test.cpu $CPUS -test.benchtime $BENCHTIME -test.benchmem" >> "$OUT/$side.txt"
  done
done
on "$ENGINE" "rm -rf $REMOTE_DIR/micro"
(cd "$OUT" && benchstat old.txt new.txt | tee benchstat.txt)

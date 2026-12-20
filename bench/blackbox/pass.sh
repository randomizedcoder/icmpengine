#!/usr/bin/env bash
# Run many rows. A run whose directory already holds "done" is skipped, so a
# stopped pass can be started again.
#
#   ROWS="T1 T2 D1" VARIANTS="N-U N-R E" RUNS=2 ./pass.sh
#   ROWS="T6 D2" PROFILE=1 ./pass.sh      one extra run per row and variant, with profiles
#
# Runs go round by repeat, then row, then variant, so that slow drift in the
# test bed does not line up with one variant.

source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

ROWS="${ROWS:?set ROWS, e.g. ROWS=\"T1 T2\"}"
VARIANTS="${VARIANTS:-N-U N-R E}"
RUNS="${RUNS:-2}"
PROFILE="${PROFILE:-0}"
export OUT_ROOT="${OUT_ROOT:-$HERE/results/$(date +%F)}"
mkdir -p "$OUT_ROOT"

failed=0
one() {
  local row="$1" variant="$2" run="$3"; shift 3
  if [[ -e "$OUT_ROOT/$row/$variant/$run/done" ]]; then
    log "skip $row $variant $run: done"
    return
  fi
  if ! "$HERE/run.sh" "$row" "$variant" "$run" "$@" >> "$OUT_ROOT/pass.log" 2>&1; then
    log "FAILED $row $variant $run (see $OUT_ROOT/pass.log)"
    failed=$((failed + 1))
  else
    log "ok $row $variant $run"
  fi
}

if [[ "$PROFILE" == 1 ]]; then
  for row in $ROWS; do for variant in $VARIANTS; do one "$row" "$variant" profile --profile; done; done
else
  for run in $(seq "$RUNS"); do
    for row in $ROWS; do for variant in $VARIANTS; do one "$row" "$variant" "$run"; done; done
  done
fi
log "pass finished, $failed failed"
(( failed == 0 ))

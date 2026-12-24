#!/usr/bin/env bash
# Run many rows. A run whose directory already holds "done" is skipped, so a
# stopped pass can be started again.
#
#   ROWS="A1-1 A1-10 A1-100" RUNS=2 ./pass.sh
#   ROWS="A1-1k A1-10k" PROFILE=1 ./pass.sh    one profiled run per row
#
# Runs go round by repeat, then row, so that slow drift in the test bed does
# not line up with one row.

source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

ROWS="${ROWS:?set ROWS, e.g. ROWS=\"A1-1 A1-10\"}"
RUNS="${RUNS:-2}"
PROFILE="${PROFILE:-0}"
export OUT_ROOT="${OUT_ROOT:-$HERE/results/$(date +%F)}"
mkdir -p "$OUT_ROOT"

failed=0
one() {
  local row="$1" run="$2"; shift 2
  if [[ -e "$OUT_ROOT/$row/$run/done" ]]; then
    log "skip $row $run: done"
    return
  fi
  if ! "$HERE/run.sh" "$row" "$run" "$@" >> "$OUT_ROOT/pass.log" 2>&1; then
    log "FAILED $row $run (see $OUT_ROOT/pass.log)"
    failed=$((failed + 1))
  else
    log "ok $row $run"
  fi
}

if [[ "$PROFILE" == 1 ]]; then
  for row in $ROWS; do one "$row" profile --profile; done
else
  for run in $(seq "$RUNS"); do
    for row in $ROWS; do one "$row" "$run"; done
  done
fi
log "pass finished, $failed failed"
(( failed == 0 ))

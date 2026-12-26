#!/usr/bin/env bash
# One run: one matrix row, one repeat.
#
#   ./run.sh ROW RUN [--profile]
#
# Results go to $OUT_ROOT/ROW/RUN/. WARMUP_S overrides the 10 s warm-up.
# OVERRIDE="TARGETS=4000 COUNT=500" changes row values for this run, for
# example to repeat a row at the knee found in A1; it is recorded in
# params.env. OVERRIDE="KTS=false" times replies when read, not by the
# kernel's receive timestamp; OVERRIDE="BATCH=1" reads one reply per system
# call; OVERRIDE="SOCKETS=4" opens four sockets per address family, each with
# RECEIVERS receivers; OVERRIDE="AUTO_SOCKETS=4" lets the engine choose, up to
# four; OVERRIDE="BACKEND=btree" uses that expiry backend;
# OVERRIDE="RXQ=1" also looks at the receive queues every 5 ms (rxq.csv);
# OVERRIDE="LOG=debug" sets the engine's log level, and keeps what its governor
# logged (governor.log);
# OVERRIDE="BURST_ON_S=30 BURST_OFF_S=45 CYCLES=10" sets the cycles of row S3, and with
# them MEASURE_S;
# OVERRIDE="BUILD=old" uses the engine that BUILD=old ./build.sh built.

source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

[[ $# -ge 2 ]] || die "usage: run.sh ROW RUN [--profile]"
ROW_ID="$1"; RUN="$2"; PROFILE=0
[[ "${3:-}" == "--profile" ]] && PROFILE=1
[[ -d "$STATE" ]] || die "run ./setup.sh first"

WARMUP_S="${WARMUP_S:-10}"
OUT_ROOT="${OUT_ROOT:-$HERE/results/$(date +%F)}"

# Sets ROW, TARGETS, RESPONDERS, FAMILY, INTERVAL_US, COUNT, TIMEOUT_MS or
# TIMEOUTS, PAYLOAD, CPUS, RECEIVERS, BACKEND, DELAY_MS, JITTER_MS, LOSS_PCT, NETEM,
# MIX, DEAD_PCT, SPECIAL, MEASURE_S, LIVE, DEAD.
row_env="$("$BIN/ieload" matrix -row "$ROW_ID")"
eval "$row_env"
OVERRIDE="${OVERRIDE:-}"
BUILD=""
[[ -z "$OVERRIDE" ]] || eval "$OVERRIDE"
# shellcheck disable=SC2153  # both come from the row
[[ -z "$TIMEOUTS" || "$TIMEOUT_MS" == 0 ]] || die "both TIMEOUT_MS=$TIMEOUT_MS and TIMEOUTS=$TIMEOUTS; empty one"
if [[ "$SPECIAL" == cycles ]]; then
  BURST_ON_S="${BURST_ON_S-60}" BURST_OFF_S="${BURST_OFF_S-60}" CYCLES="${CYCLES-3}"
  MEASURE_S="$(cycles_measure_s "$BURST_ON_S" "$BURST_OFF_S" "$CYCLES")"
fi
build_env="$BIN/build${BUILD:+-$BUILD}.env"
[[ -f "$build_env" ]] || die "no build \"$BUILD\": run BUILD=$BUILD ENGINE_REF=... ./build.sh"

out="$OUT_ROOT/$ROW_ID/$RUN"
mkdir -p "$out"
rm -f "$out/done"
{
  echo "$row_env"
  echo "OVERRIDE=\"$OVERRIDE\""
  [[ -z "$OVERRIDE" ]] || echo "$OVERRIDE" | tr ' ' '\n'
  [[ "$SPECIAL" != cycles ]] ||
    printf 'BURST_ON_S=%s\nBURST_OFF_S=%s\nCYCLES=%s\nMEASURE_S=%s\n' "$BURST_ON_S" "$BURST_OFF_S" "$CYCLES" "$MEASURE_S"
  echo "RUN=$RUN"
  echo "PROFILED=$PROFILE"
  echo "WARMUP_S=$WARMUP_S"
  echo "ISOLATED=\"$(on "$ENGINE" cat /sys/devices/system/cpu/isolated)\""
  echo "KERNEL=$(on "$ENGINE" uname -r)"
  echo "TC_VERSION=\"$(on "${RESPONDERS%% *}" tc -V)\""
  echo "QDISC_SAMPLED=1"
  echo "CLOCK_SAMPLED=1"
  cat "$build_env"
} > "$out/params.env"

trap reset_run EXIT
reset_run
log "run $ROW_ID $RUN: $TARGETS targets over $RESPONDERS, count $COUNT, interval $INTERVAL_US us, $CPUS CPUs${MIX:+, mix $MIX}${SPECIAL:+, $SPECIAL}"

# Responders: delay, jitter, loss on the replies; a collector each.
for h in $RESPONDERS; do
  dev="${RESP_IF[$h]}"
  if [[ -n "$MIX" ]]; then
    mix_nft "$MIX" "$dev" | on "$h" "nft -f -"
    mix_tc "$MIX" "$dev" | on "$h" "sh -e"
  else
    # shellcheck disable=SC2153  # NETEM comes from the row
    netem="$(netem_tc "$dev" "$DELAY_MS" "$JITTER_MS" "$LOSS_PCT" "$NETEM")"
    if [[ -n "$netem" ]]; then
      netem_nft "$dev" | on "$h" "nft -f -"
      on "$h" "sh -e" <<< "$netem"
    fi
  fi
  on "$h" "systemd-run -q --unit=ieload-collect --collect \
    $REMOTE_DIR/bbcmp collect -ifaces $dev -ethtool \$(command -v ethtool) -tc \$(command -v tc) -out $REMOTE_DIR/collect.jsonl"
done

# The change to the test bed this row makes.
extra=()
case "$SPECIAL" in
  "") ;;
  rmem-small) on "$ENGINE" "sysctl -q -w net.core.rmem_default=65536" ;;
  rmem-default) on "$ENGINE" "sysctl -q -w net.core.rmem_default=212992" ;;
  unreach)
    nft_unreach | on hp2 "nft -f -"
    # No rate limit for host unreachable (type 3): clear its bit in the mask.
    on hp2 "sysctl -q -w net.ipv4.icmp_ratelimit=0 net.ipv4.icmp_ratemask=$(( $(saved hp2 icmp_ratemask) & ~8 ))" ;;
  unreach-limited) nft_unreach | on hp2 "nft -f -" ;;
  responder-gone)
    gone=$((WARMUP_S + 20))
    # AccuracySec: a timer otherwise fires up to a minute late.
    on hp2 "systemd-run -q --unit=ieload-gone --on-active=${gone}s --timer-property=AccuracySec=100ms ip route del local ${LIVE4[hp2]} dev lo
            systemd-run -q --unit=ieload-back --on-active=$((gone + 30))s --timer-property=AccuracySec=100ms ip route replace local ${LIVE4[hp2]} dev lo" ;;
  close) extra+=(-close-after 30s) ;;
  burst) extra+=(-burst-pct 10) ;;
  burst-fast) extra+=(-burst-pct 10 -burst-period 10s) ;;
  cycles) extra+=(-burst-pct 10 -burst-on "${BURST_ON_S}s" -burst-off "${BURST_OFF_S}s") ;;
  *) die "unknown special $SPECIAL" ;;
esac

# Engine.
timeout="-timeout ${TIMEOUT_MS}ms"
[[ -z "$TIMEOUTS" ]] || timeout="-timeouts $TIMEOUTS"
prof_flags=""
(( PROFILE )) && prof_flags="-mutex-fraction 100 -block-rate-ns 1000000"
# shellcheck disable=SC2153  # LIVE and DEAD come from the row
on "$ENGINE" "
  rm -f $REMOTE_DIR/summary.json
  systemd-run -q --unit=ieload --collect -p LimitNOFILE=65536 -E GOMAXPROCS=$CPUS \
    $REMOTE_DIR/ieload${BUILD:+-$BUILD} run -live $LIVE -dead $DEAD -targets $TARGETS -dead-pct $DEAD_PCT -family $FAMILY \
      -count $COUNT -interval ${INTERVAL_US}us $timeout -payload $PAYLOAD \
      -warmup ${WARMUP_S}s -measure ${MEASURE_S}s -receivers $RECEIVERS -backend $BACKEND ${KTS:+-kernel-timestamps=$KTS} ${BATCH:+-receive-batch $BATCH} ${SOCKETS:+-sockets $SOCKETS} ${AUTO_SOCKETS:+-auto-sockets $AUTO_SOCKETS} \
      ${MIX:+-mix $MIX} ${LOG:+-log $LOG} -delay-ms $DELAY_MS -jitter-ms $JITTER_MS -listen 127.0.0.1:$METRICS_PORT $prof_flags ${extra[*]} \
      -linger 2s -summary $REMOTE_DIR/summary.json
  for _ in \$(seq 50); do curl -sf -o /dev/null http://127.0.0.1:$METRICS_PORT/metrics && break; sleep 0.1; done
  pid=\$(systemctl show -p MainPID --value ieload)
  [[ \$pid != 0 ]] || { echo 'ieload did not start'; journalctl -u ieload --no-pager | tail -20; exit 1; }
  systemd-run -q --unit=ieload-collect --collect \
    $REMOTE_DIR/bbcmp collect -pid \$pid -metrics http://127.0.0.1:$METRICS_PORT/metrics \
      -ifaces $ENGINE_IFS -ethtool \$(command -v ethtool) -out $REMOTE_DIR/collect.jsonl
"
# Real-time priority: the engine can keep every CPU busy, and must not hold it up.
[[ -z "${RXQ:-}" ]] || on "$ENGINE" "systemd-run -q --unit=ieload-rxq --collect \
  -p CPUSchedulingPolicy=fifo -p CPUSchedulingPriority=10 $REMOTE_DIR/bbcmp rxq -every 5ms -out $REMOTE_DIR/rxq.csv"

# Profiles, from the middle of the measured time, on a run of their own.
if (( PROFILE )); then
  on "$ENGINE" "
    mkdir -p $REMOTE_DIR/prof && rm -f $REMOTE_DIR/prof/*
    sleep $((WARMUP_S + 15))
    pid=\$(systemctl show -p MainPID --value ieload)
    cd $REMOTE_DIR/prof
    perf record -q -g -F 499 -a -o perf-all.data -- sleep 20 2> perf.err &
    curl -s -o cpu.pprof 'http://127.0.0.1:$METRICS_PORT/debug/pprof/profile?seconds=20'
    wait
    perf record -q -g -F 999 -p \$pid -o perf.data -- sleep 10 2>> perf.err
    for p in allocs heap mutex block goroutine; do curl -s -o \$p.pprof http://127.0.0.1:$METRICS_PORT/debug/pprof/\$p; done
    curl -s -o trace.out 'http://127.0.0.1:$METRICS_PORT/debug/pprof/trace?seconds=2'
    perf report -i perf.data --no-children --sort dso,symbol 2> /dev/null | head -150 > perf.txt || true
    perf report -i perf-all.data --no-children --sort cpu,dso,symbol 2> /dev/null | head -200 > perf-all.txt || true
    rm -f perf.data perf-all.data
  " &
  profile_job=$!
fi

# Wait for the engine run to end: warm-up, measured time, the last Pings.
deadline=$((SECONDS + WARMUP_S + MEASURE_S + 120))
until [[ "$(on "$ENGINE" systemctl is-active ieload 2>/dev/null)" != active ]]; do
  (( SECONDS < deadline )) || { on "$ENGINE" systemctl stop ieload; die "ieload did not finish"; }
  sleep 5
done
(( PROFILE )) && { wait "$profile_job" || true; }

# Collect.
on "$ENGINE" "
  systemctl stop ieload-collect
  journalctl -u ieload --since '-$((WARMUP_S + MEASURE_S + 300))s' --no-pager -o cat > $REMOTE_DIR/journal.txt
  tail -n 300 $REMOTE_DIR/journal.txt > $REMOTE_DIR/ieload.log
  grep 'sockets per family' $REMOTE_DIR/journal.txt > $REMOTE_DIR/governor.log || true
  rm $REMOTE_DIR/journal.txt
"
fetch() { rsync -a -e "ssh -o BatchMode=yes" "root@$1:$REMOTE_DIR/$2" "$out/$3"; }
fetch "$ENGINE" collect.jsonl collect-engine.jsonl
if [[ -n "${RXQ:-}" ]]; then
  on "$ENGINE" systemctl stop ieload-rxq
  fetch "$ENGINE" rxq.csv rxq.csv
fi
fetch "$ENGINE" ieload.log ieload.log
[[ -z "${LOG:-}" ]] || fetch "$ENGINE" governor.log governor.log
for h in $RESPONDERS; do
  on "$h" "systemctl stop ieload-collect"
  on "$h" "tc -s qdisc show dev ${RESP_IF[$h]}" > "$out/qdisc-$h.txt" || true
  fetch "$h" collect.jsonl "collect-$h.jsonl"
done
(( PROFILE )) && rsync -a -e "ssh -o BatchMode=yes" "root@$ENGINE:$REMOTE_DIR/prof/" "$out/prof/"
fetch "$ENGINE" summary.json summary.json || die "no summary: see $out/ieload.log"
touch "$out/done"
log "run $ROW_ID $RUN done: $(jq -r '"\(.sent_per_s|floor) sent/s, \(.live_success_pct) % ok, rtt p50 \(.rtt.p50_us) us p99 \(.rtt.p99_us) us"' "$out/summary.json" 2>/dev/null || echo "$out")"

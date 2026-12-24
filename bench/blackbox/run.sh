#!/usr/bin/env bash
# One run: one matrix row, one variant, one repeat.
#
#   ./run.sh ROW VARIANT RUN [--profile]
#
# VARIANT is N-U (native, unprivileged sockets), N-R (native, raw sockets) or
# E (icmpengine). Results go to $OUT_ROOT/ROW/VARIANT/RUN/.
# WARMUP_S and MEASURE_S override the 30 s and 120 s defaults.

source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

[[ $# -ge 3 ]] || die "usage: run.sh ROW VARIANT RUN [--profile]"
ROW_ID="$1"; VARIANT="$2"; RUN="$3"; PROFILE=0
[[ "${4:-}" == "--profile" ]] && PROFILE=1

WARMUP_S="${WARMUP_S:-30}"
MEASURE_S="${MEASURE_S:-120}"
# The exporter is killed if the available memory of its host falls below this.
GUARD_AVAIL_MB="${GUARD_AVAIL_MB:-8192}"
OUT_ROOT="${OUT_ROOT:-$HERE/results/$(date +%F)}"

# Sets ROW, TARGETS, INTERVAL_S, FAMILY, MIX, DELAY_MS, JITTER_MS, LOSS_PCT,
# DEAD_PCT, PAYLOAD, DONT_FRAGMENT, CPUS, NOFILE, TIMEOUT_S.
row_env="$("$BIN/bbcmp" matrix -row "$ROW_ID")"
eval "$row_env"

case "$VARIANT" in
  N-U) implementation=native;     ping_range="$PING_RANGE_DEFAULT"; caps=() ;;
  N-R) implementation=native;     ping_range="1 0";                 caps=(-p AmbientCapabilities=CAP_NET_RAW) ;;
  E)   implementation=icmpengine; ping_range="$PING_RANGE_DEFAULT"; caps=() ;;
  *)   die "unknown variant $VARIANT" ;;
esac
if [[ "$FAMILY" == 6 ]]; then live="$LIVE6"; dead="$DEAD6"; proto=ip6; else live="$LIVE4"; dead="$DEAD4"; proto=ip4; fi

out="$OUT_ROOT/$ROW_ID/$VARIANT/$RUN"
mkdir -p "$out"
rm -f "$out/done"
{
  echo "$row_env"
  echo "VARIANT=$VARIANT"
  echo "RUN=$RUN"
  echo "PROFILED=$PROFILE"
  echo "WARMUP_S=$WARMUP_S"
  echo "MEASURE_S=$MEASURE_S"
  echo "ISOLATED=$(on "$EXPORTER" cat /sys/devices/system/cpu/isolated)"
  cat "$BIN/build.env"
} > "$out/params.env"

{
  echo "modules:"
  echo "  icmp:"
  echo "    prober: icmp"
  echo "    icmp:"
  echo "      implementation: $implementation"
  echo "      preferred_ip_protocol: $proto"
  echo "      ip_protocol_fallback: false"
  (( PAYLOAD > 0 ))        && echo "      payload_size: $PAYLOAD"
  (( DONT_FRAGMENT == 1 )) && echo "      dont_fragment: true"
  true
} > "$out/blackbox.yml"

# Mutex and block profiling cost CPU, so only the profiled run has them.
prof_env=""
(( PROFILE )) && prof_env="-E BBCMP_MUTEX_FRACTION=100 -E BBCMP_BLOCK_RATE_NS=1000000"

trap reset_run EXIT
reset_run
log "run $ROW_ID $VARIANT $RUN: $TARGETS targets every $INTERVAL_S s, $DEAD_PCT % dead, delay $DELAY_MS ms${MIX:+, mix $MIX}, $CPUS CPUs"

# Responder: delay, jitter and loss on the replies.
if [[ -n "$MIX" ]]; then
  mix_nft "$MIX" "$RESPONDER_IF" | on "$RESPONDER" "nft -f -"
  mix_tc "$MIX" "$RESPONDER_IF" | on "$RESPONDER" "sh -e"
elif (( DELAY_MS > 0 )) || [[ "$LOSS_PCT" != 0 ]]; then
  netem="limit $NETEM_LIMIT"
  (( DELAY_MS > 0 ))        && netem+=" delay ${DELAY_MS}ms"
  (( JITTER_MS > 0 ))       && netem+=" ${JITTER_MS}ms"
  [[ "$LOSS_PCT" != 0 ]]    && netem+=" loss ${LOSS_PCT}%"
  on "$RESPONDER" "tc qdisc replace dev $RESPONDER_IF root netem $netem"
fi
on "$RESPONDER" "systemd-run -q --unit=bbcmp-collect --collect \
  $REMOTE_DIR/bbcmp collect -out $REMOTE_DIR/collect.jsonl"

# Exporter.
rsync -a --chown=root:root --chmod=F644 -e "ssh -o BatchMode=yes" "$out/blackbox.yml" "root@$EXPORTER:$REMOTE_DIR/run.yml"
on "$EXPORTER" "
  rm -f $REMOTE_DIR/aborted.txt
  sysctl -q -w net.ipv4.ping_group_range='$ping_range'
  systemd-run -q --unit=bbcmp-exporter --collect \
    -p DynamicUser=yes -p LimitNOFILE=$NOFILE ${caps[*]} \
    -E GOMAXPROCS=$CPUS $prof_env \
    $REMOTE_DIR/blackbox_exporter --config.file=$REMOTE_DIR/run.yml --web.listen-address=:9115 --log.level=warn
  for _ in \$(seq 50); do curl -sf -o /dev/null http://127.0.0.1:9115/-/healthy && break; sleep 0.1; done
  curl -sf -o /dev/null http://127.0.0.1:9115/-/healthy || { echo 'exporter did not start'; journalctl -u bbcmp-exporter --no-pager | tail -20; exit 1; }
  pid=\$(systemctl show -p MainPID --value bbcmp-exporter)
  systemd-run -q --unit=bbcmp-collect --collect \
    $REMOTE_DIR/bbcmp collect -pid \$pid -metrics http://127.0.0.1:9115/metrics -out $REMOTE_DIR/collect.jsonl \
      -kill-below-mb $GUARD_AVAIL_MB -abort-file $REMOTE_DIR/aborted.txt
"

# Profiles, from the middle of the measured time, on a run of their own.
if (( PROFILE )); then
  on "$EXPORTER" "
    mkdir -p $REMOTE_DIR/prof && rm -f $REMOTE_DIR/prof/*
    sleep $((WARMUP_S + 15))
    pid=\$(systemctl show -p MainPID --value bbcmp-exporter)
    cd $REMOTE_DIR/prof
    perf record -q -g -F 499 -p \$pid -o perf.data -- sleep 30 2> perf.err &
    curl -s -o cpu.pprof 'http://127.0.0.1:9115/debug/pprof/profile?seconds=30'
    wait
    for p in allocs heap mutex block goroutine; do curl -s -o \$p.pprof http://127.0.0.1:9115/debug/pprof/\$p; done
    curl -s -o trace.out 'http://127.0.0.1:9115/debug/pprof/trace?seconds=2'
    perf report -i perf.data --no-children --sort dso,symbol 2> /dev/null | head -150 > perf.txt || true
    rm -f perf.data
  " &
  profile_job=$!
fi

# Driver. Blocks for the warm-up, the measured time and the last timeouts.
drive_status=0
on "$DRIVER" "
  ulimit -n 524288
  export GOGC=${DRIVER_GOGC:-100} GOMEMLIMIT=${DRIVER_GOMEMLIMIT:-off}
  $REMOTE_DIR/bbcmp drive -url $EXPORTER_URL -module icmp -live $live -dead $dead \
    -targets $TARGETS -dead-pct $DEAD_PCT -interval ${INTERVAL_S}s -warmup ${WARMUP_S}s -measure ${MEASURE_S}s \
    -timeout ${TIMEOUT_S}s -fd-table ${DRIVER_FD_TABLE:-0} -summary $REMOTE_DIR/drive-summary.json -log $REMOTE_DIR/drive-log.csv.gz
" || drive_status=$?
(( PROFILE )) && wait "$profile_job" || true

# Collect.
on "$EXPORTER" "
  systemctl is-active bbcmp-exporter > $REMOTE_DIR/exporter-active.txt || true
  systemctl show -p MemoryPeak -p CPUUsageNSec -p NRestarts bbcmp-exporter > $REMOTE_DIR/exporter-unit.txt
  inv=\$(systemctl show -p InvocationID --value bbcmp-exporter)   # this run only: the unit name is reused
  journalctl _SYSTEMD_INVOCATION_ID=\$inv --no-pager -o cat | tail -n 300 > $REMOTE_DIR/exporter.log
  journalctl _SYSTEMD_INVOCATION_ID=\$inv --no-pager -o cat | wc -l > $REMOTE_DIR/exporter-log-lines.txt
  systemctl stop bbcmp-collect
"
on "$RESPONDER" "systemctl stop bbcmp-collect"
# Queue counters of the responder: shows netem drops and that no queue filled.
on "$RESPONDER" "tc -s qdisc show dev $RESPONDER_IF" > "$out/qdisc-hp2.txt" || true
fetch() { rsync -a -e "ssh -o BatchMode=yes" "root@$1:$REMOTE_DIR/$2" "$out/$3"; }
fetch "$EXPORTER" collect.jsonl collect-hp1.jsonl
fetch "$RESPONDER" collect.jsonl collect-hp2.jsonl
fetch "$EXPORTER" exporter.log exporter.log
fetch "$EXPORTER" exporter-unit.txt exporter-unit.txt
fetch "$EXPORTER" exporter-active.txt exporter-active.txt
fetch "$EXPORTER" exporter-log-lines.txt exporter-log-lines.txt
fetch "$EXPORTER" aborted.txt aborted.txt 2> /dev/null || true   # only there if the memory guard fired
fetch "$DRIVER" drive-summary.json drive-summary.json || true
fetch "$DRIVER" drive-log.csv.gz drive-log.csv.gz || true
if (( PROFILE )); then
  rsync -a -e "ssh -o BatchMode=yes" "root@$EXPORTER:$REMOTE_DIR/prof/" "$out/prof/"
fi

(( drive_status == 0 )) || die "driver failed with status $drive_status"
touch "$out/done"
log "run $ROW_ID $VARIANT $RUN done: $out"

#!/usr/bin/env bash
# Run a whole experiment: every variant in experiments/NAME.conf, then a
# report for each. docs/experiments/NAME.md says what it is for and what came
# out; README.md says how to prepare the hosts.
#
#   ./experiment.sh NAME             run it (setup.sh first)
#   ./experiment.sh NAME --dry-run   print the commands; touches no host
#
# A conf line is "dir | OVERRIDE | rows | runs", where runs is a number, or
# "profile" for one profiled run per row. "#" starts a comment. Variants take
# turns, repeat by repeat, so slow drift in the test bed does not line up with
# one of them; profiled runs come last.
#
# A line "@build NAME COMMIT [POLICY]" names an engine that variants use with
# BUILD=NAME; POLICY is how its adaptive sockets choose their number. It is built and copied first, unless every host already has it,
# from this harness and with this Go.
#
# Results go to $OUT, by default results/<date>-NAME, in OUT/<dir>/<row>/<run>.
# Finished runs are skipped, so a stopped experiment can be started again; on
# a later day, set OUT to the directory it began in.

source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

EXPERIMENTS="${EXPERIMENTS:-$HERE/experiments}"

known() { (cd "$EXPERIMENTS" && for f in *.conf; do echo "${f%.conf}"; done) | tr '\n' ' '; }

[[ $# -ge 1 ]] || die "usage: experiment.sh NAME [--dry-run]; experiments: $(known)"
NAME="$1"; DRY=0
case "${2:-}" in
  "") ;;
  --dry-run) DRY=1 ;;
  *) die "unknown argument $2" ;;
esac
conf="$EXPERIMENTS/$NAME.conf"
[[ -f "$conf" ]] || die "no experiment $NAME; experiments: $(known)"

trim() { local s="$1"; s="${s#"${s%%[![:space:]]*}"}"; echo "${s%"${s##*[![:space:]]}"}"; }

# Read every variant before the first run: a mistake on the last line must not
# show up an hour in.
dirs=(); overrides=(); rows=(); runs=(); max=0; n=0
builds=(); declare -A refs=() policies=()
while IFS= read -r line || [[ -n "$line" ]]; do
  n=$((n + 1))
  line="$(trim "${line%%#*}")"
  [[ -n "$line" ]] || continue
  if [[ "$line" == @* ]]; then
    read -r at b ref policy more <<< "$line"
    [[ "$at" == @build && -n "$ref" && -z "$more" ]] || die "$conf:$n: want @build NAME COMMIT [POLICY]"
    [[ "$b" =~ ^[A-Za-z0-9._-]+$ && "$ref" =~ ^[A-Za-z0-9._/-]+$ ]] || die "$conf:$n: bad build \"$b\" or commit \"$ref\""
    [[ "$policy" =~ ^[a-z]*$ ]] || die "$conf:$n: bad policy \"$policy\""
    [[ -z "${refs[$b]:-}" ]] || die "$conf:$n: build $b is named twice"
    builds+=("$b"); refs[$b]="$ref"; policies[$b]="$policy"
    continue
  fi
  bars="${line//[^|]/}"
  [[ ${#bars} == 3 ]] || die "$conf:$n: want 4 fields, dir | OVERRIDE | rows | runs"
  IFS='|' read -r d o w r <<< "$line"
  d="$(trim "$d")"; o="$(trim "$o")"; w="$(trim "$w")"; r="$(trim "$r")"
  [[ "$d" =~ ^[A-Za-z0-9._-]+$ ]] || die "$conf:$n: bad dir \"$d\""
  [[ -n "$w" ]] || die "$conf:$n: no rows"
  [[ "$r" == profile || "$r" =~ ^[1-9][0-9]*$ ]] || die "$conf:$n: runs must be a number or \"profile\", got \"$r\""
  for seen in "${dirs[@]}"; do
    [[ "$seen" != "$d" ]] || die "$conf:$n: dir $d is used twice"
  done
  dirs+=("$d"); overrides+=("$o"); rows+=("$w"); runs+=("$r")
  [[ "$r" == profile ]] || (( r <= max )) || max=$r
done < "$conf"
(( ${#dirs[@]} )) || die "$conf: no variants"

OUT="${OUT:-$HERE/results/$(date +%F)-$NAME}"

# Which build a variant's OVERRIDE picks; "" for the one without a name.
build_of() { [[ " $1 " =~ \ BUILD=([^ ]*) ]] && echo "${BASH_REMATCH[1]}" || echo ""; }
unnamed=0 # whether a variant measures the unnamed build
for o in "${overrides[@]}"; do
  b="$(build_of "$o")"
  if [[ -z "$b" ]]; then unnamed=1
  elif (( ${#builds[@]} )) && [[ -z "${refs[$b]:-}" ]]; then die "$conf: no @build line for BUILD=$b"
  fi
done

# current NAME COMMIT [POLICY]: whether every host has this build, of this commit
# and policy, by this harness and Go.
current() {
  local env_file="build${1:+-$1}.env" want h
  want="$(printf 'ICMPENGINE_COMMIT=%s\nHARNESS_COMMIT=%s\nGO_VERSION=%s' "$2" "$harness" "$goversion")"
  [[ -z "${3:-}" ]] || want+=$'\n'"POLICY=$3"
  [[ "$harness" != *-dirty && "$2" != *-dirty && "$(cat "$BIN/$env_file" 2>/dev/null)" == "$want" ]] || return 1
  for h in "${HOSTS[@]}"; do
    [[ "$(on "$h" cat "$REMOTE_DIR/$env_file" 2>/dev/null)" == "$want" ]] || return 1
  done
}

if (( DRY )); then
  for b in "${builds[@]}"; do p="${policies[$b]}"; echo "BUILD=$b ENGINE_REF=${refs[$b]} ${p:+POLICY=$p }./build.sh"; done
elif (( ${#builds[@]} )); then
  [[ -d "$STATE" ]] || die "run ./setup.sh first"
  harness="$(harness_commit)"; goversion="$(cd "$HERE" && go env GOVERSION)"
  # The unnamed build has the matrix, the report and the collector. When a
  # variant measures its engine too, only the user may replace it.
  if (( ! unnamed )) && ! current "" "$(git -C "$HERE" rev-parse --short HEAD)"; then "$HERE/build.sh"; fi
  for b in "${builds[@]}"; do
    commit="$(git -C "$HERE" rev-parse --short "${refs[$b]}^{commit}")" || die "no commit ${refs[$b]}"
    if current "$b" "$commit" "${policies[$b]}"; then log "build \"$b\" is there"
    else BUILD="$b" ENGINE_REF="$commit" POLICY="${policies[$b]}" "$HERE/build.sh"
    fi
  done
fi

if (( ! DRY )); then
  [[ -d "$STATE" ]] || die "run ./setup.sh first"
  for w in "${rows[@]}"; do
    for row in $w; do "$BIN/ieload" matrix -row "$row" > /dev/null || die "no row $row in the matrix"; done
  done
  # Say what the results will be of, before spending the time.
  for b in $(for o in "${overrides[@]}"; do u="$(build_of "$o")"; echo "${u:-.}"; done | sort -u); do
    [[ "$b" == . ]] && b=""
    env_file="$BIN/build${b:+-$b}.env"
    [[ -f "$env_file" ]] || die "no build \"$b\": run ${b:+BUILD=$b ENGINE_REF=... }./build.sh"
    log "build \"$b\": $(tr '\n' ' ' < "$env_file")"
    ! grep -q 'COMMIT=.*-dirty' "$env_file" || log "warning: it is of uncommitted changes; nobody else can repeat this"
  done
  isolated="$(on "$ENGINE" cat /sys/devices/system/cpu/isolated)"
  [[ -z "$isolated" ]] || log "warning: $ENGINE isolates CPUs $isolated; the engine will not have them all (see kexec.sh)"
fi

failed=0
# pass VARIANT RUNS PROFILE: one call of pass.sh.
pass() {
  local i="$1"
  if (( DRY )); then
    echo "OUT_ROOT=$OUT/${dirs[$i]} OVERRIDE=\"${overrides[$i]}\" ROWS=\"${rows[$i]}\" RUNS=$2 PROFILE=$3 ./pass.sh"
    return
  fi
  log "${dirs[$i]}: ${overrides[$i]:-no override}"
  OUT_ROOT="$OUT/${dirs[$i]}" OVERRIDE="${overrides[$i]}" ROWS="${rows[$i]}" RUNS="$2" PROFILE="$3" "$HERE/pass.sh" ||
    failed=$((failed + 1))
}

# pass.sh does runs 1 to RUNS and skips those done, so round N adds run N.
for ((round = 1; round <= max; round++)); do
  for i in "${!dirs[@]}"; do
    [[ "${runs[$i]}" == profile ]] || (( runs[i] < round )) || pass "$i" "$round" 0
  done
done
for i in "${!dirs[@]}"; do
  [[ "${runs[$i]}" != profile ]] || pass "$i" 1 1
done

for d in "${dirs[@]}"; do
  if (( DRY )); then
    echo "./bin/ieload report -dir $OUT/$d -csv $OUT/$d/results.csv -summary $OUT/$d/summary.md"
  else
    "$BIN/ieload" report -dir "$OUT/$d" -csv "$OUT/$d/results.csv" -summary "$OUT/$d/summary.md" || failed=$((failed + 1))
  fi
done
(( DRY )) || log "experiment $NAME finished in $OUT"
(( failed == 0 )) || die "$failed passes or reports failed; run it again to repeat only what is missing"

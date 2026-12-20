#!/usr/bin/env bash
# Undo setup.sh and every run, then compare the hosts with the snapshot.
#
#   ./teardown.sh           remove routes, netem, units and files
#   ./teardown.sh --reboot  also reboot every host that kexec-noisol.sh restarted
#                           (restores CPU isolation)

source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

[[ -d "$STATE" ]] || die "no $STATE: nothing was set up from here"

reset_run
del_routes
for h in "${HOSTS[@]}"; do
  on "$h" "rm -rf $REMOTE_DIR"
done

boot_id() { on "$1" cat /proc/sys/kernel/random/boot_id 2>/dev/null; }

if [[ "${1:-}" == "--reboot" ]]; then
  for h in "${HOSTS[@]}"; do
    [[ -e "$STATE/kexec-$h" ]] || continue
    before="$(boot_id "$h")"
    log "rebooting $h"
    on "$h" "systemd-run --on-active=2 --timer-property=AccuracySec=100ms systemctl reboot" || true
    deadline=$((SECONDS + ${WAIT_S:-300}))
    until now="$(boot_id "$h")" && [[ -n "$now" && "$now" != "$before" ]]; do
      (( SECONDS < deadline )) || die "$h did not come back"
      sleep 5
    done
    rm -f "$STATE/kexec-$h"
  done
  sleep 20 # let the links and addresses settle
fi

bad=0
for h in "${HOSTS[@]}"; do
  if diff -u "$STATE/snapshot-$h.txt" <(snapshot "$h") > "$STATE/diff-$h.txt"; then
    log "$h: as found"
  else
    log "$h: differs from the snapshot:"
    cat "$STATE/diff-$h.txt" >&2
    bad=1
  fi
done
if (( bad )); then
  die "hosts are not as found; snapshot kept in $STATE"
fi
if compgen -G "$STATE/kexec-*" > /dev/null; then
  die "hosts still run without CPU isolation: $(cd "$STATE" && echo kexec-*); run ./teardown.sh --reboot"
fi
rm -rf "$STATE"
log "teardown done"

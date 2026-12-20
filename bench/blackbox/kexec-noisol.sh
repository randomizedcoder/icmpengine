#!/usr/bin/env bash
# Restart a host on the same kernel without CPU isolation.
# Nothing is written to disk: a normal reboot restores isolation.
#
# usage: KEXEC_UNPROVEN=1 kexec-noisol.sh [HOST]     default: the exporter host
#
#   KEXEC_APPEND    extra kernel parameters
#
# What happened on hp1 and hp3 (Ryzen 2400G, amdgpu):
#   1. One kexec from a normally booted host, with module_blacklist=amdgpu
#      (the default here): works. Seen once, on hp1.
#   2. kexec without the blacklist: the host came back with all CPUs, but the
#      amdgpu probe span in register reads for ever. That held one CPU and
#      stalled the whole host for 80 ms at a time, which spoils every latency
#      number. `udevadm settle` below catches this.
#   3. A second kexec from that state: the host never came back and needed a
#      power cycle.
# So the script refuses to run without KEXEC_UNPROVEN=1, and refuses a host
# that already runs without isolation.

source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

HOST="${1:-$EXPORTER}"
WAIT_S="${WAIT_S:-300}"
KEXEC_APPEND="${KEXEC_APPEND-module_blacklist=amdgpu}"

[[ "${KEXEC_UNPROVEN:-0}" == 1 ]] || die "read the header of $0 first, then set KEXEC_UNPROVEN=1"

if [[ -z "$(on "$HOST" cat /sys/devices/system/cpu/isolated)" ]]; then
  log "$HOST already runs without isolation"
  exit 0
fi

boot_id() { on "$HOST" cat /proc/sys/kernel/random/boot_id 2>/dev/null; }
before="$(boot_id)"

log "kexec on $HOST"
mkdir -p "$STATE" && touch "$STATE/kexec-$HOST"
# shellcheck disable=SC2016  # expanded on the host
on "$HOST" '
  cmd=$(sed -E "s/ (isolcpus|nohz_full|rcu_nocbs|module_blacklist)=[^ ]*//g" /proc/cmdline)
  kexec -l /run/current-system/kernel --initrd=/run/current-system/initrd --command-line="$cmd '"$KEXEC_APPEND"'"
  systemd-run --on-active=2 --timer-property=AccuracySec=100ms systemctl kexec
'

# A changed boot id, not a reachable host, shows that the restart happened.
deadline=$((SECONDS + WAIT_S))
until now="$(boot_id)" && [[ -n "$now" && "$now" != "$before" ]]; do
  (( SECONDS < deadline )) || die "$HOST did not come back within $WAIT_S s"
  sleep 5
done

isolated="$(on "$HOST" cat /sys/devices/system/cpu/isolated)"
[[ -z "$isolated" ]] || die "$HOST is back but CPUs $isolated are still isolated"
# A device probe that never ends shows up as udev never settling.
on "$HOST" "udevadm settle -t 90" || die "$HOST is back but udev does not settle: look for a stuck udev worker"
log "$HOST is back: $(on "$HOST" 'nproc; cat /proc/cmdline')"
log "run ./setup.sh --routes-only next"

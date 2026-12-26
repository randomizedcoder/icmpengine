#!/usr/bin/env bash
# Restart the engine host without CPU isolation, with bench/blackbox's
# kexec-noisol.sh (read its header: it is not proven). The marker it leaves
# goes into this directory's state, so ./teardown.sh --reboot restores
# isolation.

source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
[[ -d "$STATE" ]] || die "run ./setup.sh first"
STATE="$STATE" "$HERE/../blackbox/kexec-noisol.sh" "${1:-$ENGINE}"
"$HERE/setup.sh" --routes-only

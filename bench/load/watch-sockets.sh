#!/usr/bin/env bash
# Print the number of ICMP sockets open on the engine host each time it changes,
# until stopped: Unix time, IPv4, IPv6. To check Engine.Sockets() against the
# kernel, which counts the sockets of every process and those no longer sent from.
#
#   ./watch-sockets.sh > sockets.txt & w=$!
#   ./experiment.sh auto-sockets-calibration
#   kill $w

source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

# The loop ends with the connection: its next line has nowhere to go.
# shellcheck disable=SC2016  # expanded on the host
exec ssh -o BatchMode=yes "root@$ENGINE" 'while :; do
  echo "$(date +%s.%N) $(($(wc -l < /proc/net/icmp) - 1)) $(($(wc -l < /proc/net/icmp6) - 1))"
  sleep 0.25
done' > >(awk '{ k = $2 " " $3; if (k != last) { printf "%.2f %s\n", $1, k; fflush(); last = k } }')

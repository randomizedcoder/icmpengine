#!/usr/bin/env bash
# Build bbcmp and blackbox_exporter and copy them to the hosts.
#
#   BLACKBOX_DIR=~/src/blackbox_exporter BLACKBOX_REF=icmp-engine-backend ./build.sh
#
# The exporter is built from a clean export of BLACKBOX_REF, so uncommitted
# changes in that checkout are not included.

source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

BLACKBOX_DIR="${BLACKBOX_DIR:?set BLACKBOX_DIR to a blackbox_exporter checkout}"
BLACKBOX_REF="${BLACKBOX_REF:-icmp-engine-backend}"
NO_COPY="${NO_COPY:-0}"

mkdir -p "$BIN"
export CGO_ENABLED=0

log "building bbcmp"
(cd "$HERE" && go build -trimpath -o "$BIN/bbcmp" .)

commit="$(git -C "$BLACKBOX_DIR" rev-parse --short "$BLACKBOX_REF")"
src="$(mktemp -d)"
trap 'rm -rf "$src"' EXIT
git -C "$BLACKBOX_DIR" archive "$BLACKBOX_REF" | tar -x -C "$src"

# Add the profile-rate file to the build without changing the source tree.
cat > "$src/overlay.json" <<JSON
{"Replace": {"$src/bbcmp_profrates.go": "$HERE/_overlay/profrates.go"}}
JSON
log "building blackbox_exporter at $commit"
(cd "$src" && go build -trimpath -buildvcs=false -overlay "$src/overlay.json" -o "$BIN/blackbox_exporter" .)

{
  echo "BLACKBOX_COMMIT=$commit"
  echo "ICMPENGINE_COMMIT=$(git -C "$HERE" rev-parse --short HEAD)"
  echo "ICMPENGINE_MODULE=$(cd "$src" && go list -m -f '{{.Version}}' github.com/randomizedcoder/icmpengine 2>/dev/null || echo none)"
  echo "GO_VERSION=$(go env GOVERSION)"
} > "$BIN/build.env"
cat "$BIN/build.env" >&2

if [[ "$NO_COPY" == 1 ]]; then
  exit 0
fi
for h in "${HOSTS[@]}"; do
  log "copying to $h"
  on "$h" "mkdir -p $REMOTE_DIR && chmod 755 $REMOTE_DIR"
  # Root runs these on the hosts: root-owned, writable by nobody else.
  rsync -a --chown=root:root --chmod=D755,F755 -e "ssh -o BatchMode=yes" "$BIN/bbcmp" "$BIN/blackbox_exporter" "$BIN/build.env" "root@$h:$REMOTE_DIR/"
done

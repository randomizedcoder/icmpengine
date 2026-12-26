#!/usr/bin/env bash
# Build ieload and bbcmp (the collector) and copy them to the hosts.
#
#   ./build.sh                        build and copy
#   NO_COPY=1 ./build.sh              build only
#   ENGINE_REF=origin/main ./build.sh this harness, that commit's engine
#   BUILD=old ENGINE_REF=... ./build.sh   the same as ieload-old, next to the
#                                     others; a run uses it with OVERRIDE="BUILD=old"
#   POLICY=standing ./build.sh        an engine whose adaptive sockets use that
#                                     policy; recorded in the .env. Only an engine
#                                     that has several, as 2f2b862, can do it
#
# ieload is built from the working tree, so it measures the engine as it is
# checked out, including uncommitted changes; build.env records whether the
# tree was clean. With ENGINE_REF, the harness is still the working tree's,
# and the engine is that commit's, from a temporary worktree. HARNESS_COMMIT is
# the last commit that changed the harness's own Go code.

source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

mkdir -p "$BIN"
export CGO_ENABLED=0 GOOS=linux GOARCH=amd64

ENGINE_REF="${ENGINE_REF:-}"
BUILD="${BUILD:-}"
POLICY="${POLICY:-}"
[[ "$BUILD" =~ ^[A-Za-z0-9._-]*$ ]] || die "bad BUILD \"$BUILD\""
[[ "$POLICY" =~ ^[a-z]*$ ]] || die "bad POLICY \"$POLICY\""
ieload="ieload${BUILD:+-$BUILD}"; env_file="build${BUILD:+-$BUILD}.env"
modfile=(); src="$HERE/../.."
if [[ -n "$ENGINE_REF" ]]; then
  commit="$(git -C "$HERE" rev-parse --short "$ENGINE_REF^{commit}")" || die "no commit $ENGINE_REF"
  tmp="$(mktemp -d)"
  trap 'git -C "$HERE" worktree remove --force "$tmp/src" 2>/dev/null; rm -rf "$tmp"' EXIT
  src="$tmp/src"
  git -C "$HERE" worktree add -q --detach "$src" "$commit"
  cp "$HERE/go.mod" "$HERE/go.sum" "$tmp/"
  go mod edit -replace "github.com/randomizedcoder/icmpengine=$src" "$tmp/go.mod"
  modfile=(-modfile "$tmp/go.mod")
  # An engine before kernel timestamps lacks their API (engine_old.go).
  # One before several sockets per family lacks theirs (engine_nosockets.go),
  # and one before adaptive sockets theirs (engine_noautosockets.go).
  if ! grep -q 'func WithKernelTimestamps' "$tmp"/src/*.go; then
    modfile+=(-tags oldengine)
  elif ! grep -q 'func WithSockets' "$tmp"/src/*.go; then
    modfile+=(-tags nosockets)
  elif ! grep -q 'func WithAutoSockets' "$tmp"/src/*.go; then
    modfile+=(-tags noautosockets)
  fi
else
  dirty=""
  # Results are not part of the build; those of an earlier run do not count.
  [[ -z "$(git -C "$HERE" status --porcelain -- ../.. ':(exclude,top)bench/*/results/*' 2>/dev/null)" ]] || dirty="-dirty"
  commit="$(git -C "$HERE" rev-parse --short HEAD)$dirty"
fi

ldflags=()
if [[ -n "$POLICY" ]]; then
  check_policy "$src" "$POLICY"
  ldflags=(-ldflags "-X github.com/randomizedcoder/icmpengine.autoPolicy=$POLICY")
fi

log "building $ieload (engine $commit${POLICY:+, policy $POLICY})"
(cd "$HERE" && go build "${modfile[@]}" "${ldflags[@]}" -trimpath -o "$BIN/$ieload" .)
log "building bbcmp"
(cd "$HERE/../blackbox" && go build -trimpath -o "$BIN/bbcmp" .)

{
  echo "ICMPENGINE_COMMIT=$commit"
  echo "HARNESS_COMMIT=$(harness_commit)"
  echo "GO_VERSION=$(cd "$HERE" && go env GOVERSION)"
  [[ -z "$POLICY" ]] || echo "POLICY=$POLICY"
} > "$BIN/$env_file"
cat "$BIN/$env_file" >&2

[[ "${NO_COPY:-0}" == 1 ]] && exit 0
for h in "${HOSTS[@]}"; do
  log "copying to $h"
  on "$h" "mkdir -p $REMOTE_DIR && chmod 755 $REMOTE_DIR"
  # Root runs these on the hosts: root-owned, writable by nobody else.
  rsync -a --chown=root:root --chmod=D755,F755 -e "ssh -o BatchMode=yes" "$BIN/$ieload" "$BIN/bbcmp" "$BIN/$env_file" "root@$h:$REMOTE_DIR/"
done

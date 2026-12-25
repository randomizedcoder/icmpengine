# load: the harness of bench/load, with the tools it needs on this machine.
#
#   load COMMAND [ARG...]
#
# Commands are the scripts of bench/load, without ".sh":
#   build, setup, kexec, experiment, pass, run, z0, microbench, teardown
# and
#   ieload   the load tool itself, as built (matrix, report)
#   list     the experiments
#
# It runs the scripts of the checkout it is started in, so results and state
# stay there; the Nix wrapper only fixes the versions of Go and the tools.
# Settings go through the environment: ROWS="H3" load pass. bench/load/README.md
# has the steps.
set -euo pipefail

usage() {
  echo 'usage: load build|setup|kexec|experiment|pass|run|z0|microbench|teardown|ieload|list [ARG...]' >&2
  exit 2
}

[ "$#" -ge 1 ] || usage
cmd="$1"
shift

top="$(git rev-parse --show-toplevel 2>/dev/null)" || top="."
dir="$top/bench/load"
[ -f "$dir/lib.sh" ] || {
  echo "load: no bench/load here; run it inside a checkout of icmpengine" >&2
  exit 1
}

# The Go of the wrapper, never one that go.mod or the user's settings fetch.
export GOTOOLCHAIN=local

case "$cmd" in
  build | setup | kexec | experiment | pass | run | z0 | microbench | teardown)
    exec bash "$dir/$cmd.sh" "$@"
    ;;
  ieload)
    [ -x "$dir/bin/ieload" ] || {
      echo "load: no ieload yet; run: load build" >&2
      exit 1
    }
    exec "$dir/bin/ieload" "$@"
    ;;
  list)
    for f in "$dir"/experiments/*.conf; do basename "$f" .conf; done
    ;;
  *) usage ;;
esac

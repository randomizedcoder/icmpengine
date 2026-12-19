# nix/tests/bench.nix
#
# `nix run .#bench`: the Go benchmarks, from the vendored tree so the run is
# offline and reproducible. Extra arguments replace the default
# `-bench . -benchmem`.
#
{
  writeShellApplication,
  go,
  vendoredSource,
}:
writeShellApplication {
  name = "icmpengine-bench";
  runtimeInputs = [ go ];
  meta.description = "Run the Go benchmarks (extra args go to go test)";
  text = ''
    workdir=$(mktemp -d)
    trap 'rm -rf "$workdir"' EXIT
    cp -r ${vendoredSource}/. "$workdir"
    chmod -R +w "$workdir"
    cd "$workdir"
    export CGO_ENABLED=0 GOFLAGS=-mod=vendor GOTOOLCHAIN=local
    if [ "$#" -eq 0 ]; then
      set -- -bench . -benchmem
    fi
    go test -run '^$' "$@" .
  '';
}

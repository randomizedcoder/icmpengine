# nix/govulncheck-fresh.nix
#
# `nix run .#govulncheck-fresh`: govulncheck both modules of the checkout
# against the live vulnerability database. checks.govulncheck is the pinned,
# offline counterpart.
#
{
  lib,
  writeShellApplication,
  go,
  govulncheck,
  goModules,
}:
writeShellApplication {
  name = "icmpengine-govulncheck-fresh";
  runtimeInputs = [
    go
    govulncheck
  ];
  meta.description = "govulncheck the checkout against the live vulnerability database";
  text = ''
    if [[ ! -f go.mod || ! -f cmd/icmpengine/go.mod ]]; then
      echo "run from the icmpengine repository root" >&2
      exit 2
    fi
    export GOTOOLCHAIN=local
    rc=0
    for dir in ${toString (lib.mapAttrsToList (_: m: m.dir) goModules)}; do
      echo "==> $dir: go mod verify"
      (cd "$dir" && go mod verify) || rc=1
      echo "==> $dir: govulncheck"
      (cd "$dir" && govulncheck ./...) || rc=1
    done
    exit "$rc"
  '';
}

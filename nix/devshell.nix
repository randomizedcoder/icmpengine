# nix/devshell.nix
#
# `nix develop`: the same Go and tools the checks use, plus editor and
# network debugging tools.
#
{
  lib,
  mkShell,
  writeShellScriptBin,
  go,
  formatter,
  fuzz-all,
  settings,
  gopls,
  gotools,
  delve,
  go-tools, # staticcheck
  goperf, # benchstat
  golangci-lint,
  gosec,
  govulncheck,
  statix,
  deadnix,
  iproute2,
  tcpdump,
  curl,
  jq,
  skopeo,
}:
let
  # lint-quick, lint, lint-perf, lint-comprehensive: settings.lintTiers over
  # the checkout.
  # The configs ask for vendor mode, which is right for the sandboxed checks;
  # a checkout has no vendor/ directory, hence readonly here.
  lintScripts = lib.mapAttrsToList (
    name: tier:
    writeShellScriptBin (lib.removePrefix "golangci-" name) ''
      exec golangci-lint run --config ${tier.config} --timeout ${tier.timeout} \
        --modules-download-mode=readonly "$@" ./...
    ''
  ) settings.lintTiers;
in
mkShell {
  name = "icmpengine-dev";

  packages = [
    go
    formatter
    fuzz-all
    gopls
    gotools
    delve
    go-tools
    goperf
    golangci-lint
    gosec
    govulncheck
    statix
    deadnix
    iproute2
    tcpdump
    curl
    jq
    skopeo
  ]
  ++ lintScripts;

  env.CGO_ENABLED = "0";

  shellHook = ''
    cat <<EOF
    icmpengine dev shell — $(go version)

      go test ./...        the suite (socket tests need ping permission, below)
      lint-quick | lint | lint-perf | lint-comprehensive [--fix]    golangci-lint tiers
      benchstat OLD NEW    compare go test -bench runs (or: nix run .#bench-stat)
      fuzz-all             fuzz every target (FUZZTIME=30s fuzz-all)
      nix fmt              format *.nix and *.go
      nix flake check -L   every lint, test and microVM test

    nix/README.md lists every build, check, app and VM test.

    Non-privileged ICMP sockets need a permissive sysctl:
      sudo sysctl -w net.ipv4.ping_group_range="0 2147483647"
    EOF
  '';
}

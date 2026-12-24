# nix/checks/tools.nix
#
# Each static-analysis command, once. checks/default.nix turns them into
# gating checks and the quality report runs the same commands without
# gating, so the two cannot drift apart.
#
#   go    run in a Go module of the vendored tree (mkGoCheck); $ROOT is the
#         repository root
#   tree  run at the top of the whole repository, Nix files included
#
{
  lib,
  golangci-lint,
  gosec,
  statix,
  deadnix,
  formatter,
  settings,
}:
{
  go = {
    # vmtest: the microVM integration tests, which no other build compiles.
    go-vet.script = "go vet -tags vmtest ./...";

    # Modernisations `go fix` would still make (range-over-int, errors.AsType
    # and the like, up to the release in go.mod). Apply them with the command
    # below, in the module's directory.
    go-fix.script = ''
      if ! go fix -diff -tags vmtest ./... > "$HOME/fix.diff" || [ -s "$HOME/fix.diff" ]; then
        cat "$HOME/fix.diff"
        echo "go-fix: run 'go fix -tags vmtest ./...'"
        exit 1
      fi
    '';

    # A module with a cmd/ directory (the library) skips it: cmd/icmpengine
    # is a module of its own, scanned by go-sec-cmd. So is bench/load, which
    # nix does not vendor, so nothing here can scan it.
    go-sec = {
      tools = [ gosec ];
      script = ''
        gosec -exclude=${lib.concatStringsSep "," settings.gosecExcludes} \
          $([ -d cmd ] && echo -exclude-dir=cmd -exclude-dir=bench/load) -fmt=text ./...
      '';
    };
  }
  # golangci-lint-quick, golangci-lint, golangci-lint-comprehensive.
  // lib.mapAttrs (_: tier: {
    tools = [ golangci-lint ];
    script = ''
      golangci-lint run --config $ROOT/${tier.config} --timeout ${tier.timeout} \
        --max-issues-per-linter=0 --max-same-issues=0 ./...
    '';
  }) settings.lintTiers;

  tree = {
    fmt = {
      tools = [ formatter ];
      script = "treefmt --ci";
    };
    statix = {
      tools = [ statix ];
      script = "statix check .";
    };
    deadnix = {
      tools = [ deadnix ];
      script = "deadnix --fail .";
    };
  };
}

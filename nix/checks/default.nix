# nix/checks/default.nix
#
# Every static check and smoke test. Tests are in ../tests, VM tests in
# ../microvms; nix/default.nix merges all three into `checks`.
#
{
  lib,
  callPackage,
  runCommand,
  src,
  goFloor,
  icmpengine,
  mkGoCheck,
  goModules,
  checkTools,
}:
let
  library = goModules."";

  # A `tree` tool, over a writable copy of the whole repository.
  treeCheck =
    name: tool:
    runCommand "icmpengine-${name}" { nativeBuildInputs = tool.tools; } ''
      cp -r ${src} tree && chmod -R +w tree && cd tree
      ${tool.script}
      touch $out
    '';

  # vet, fix, lint (standard and performance) and gosec, once for each Go
  # module: go-vet, go-vet-cmd, ...
  perModule = lib.concatMapAttrs (
    suffix: module:
    lib.mapAttrs'
      (
        tool: args:
        let
          name = "${tool}${suffix}";
        in
        lib.nameValuePair name (mkGoCheck (module // args // { inherit name; }))
      )
      {
        inherit (checkTools.go)
          go-vet
          go-fix
          golangci-lint
          golangci-lint-perf
          go-sec
          ;
      }
  ) goModules;
in
perModule
# fmt (nixfmt, gofmt), statix, deadnix.
// lib.mapAttrs treeCheck checkTools.tree
// {
  # Tier 0 lint: the fast subset, library only.
  golangci-lint-quick = mkGoCheck (
    library // checkTools.go.golangci-lint-quick // { name = "golangci-lint-quick"; }
  );

  govulncheck = callPackage ./govulncheck.nix { };
  go-mod-hygiene = callPackage ./go-mod-hygiene.nix { };
  cross-build = callPackage ./cross-build.nix { };
  perf-guards = callPackage ./perf-guards.nix { };
  pgo-applied = callPackage ./pgo-applied.nix { };

  # go.mod's `go` line is a promise to users on that release. Everything else
  # builds with the latest Go, which accepts newer APIs; this vets and tests
  # with the floor itself.
  go-floor = mkGoCheck (
    library
    // {
      name = "go-floor";
      toolchain = goFloor;
      script = ''
        go version
        go vet ./...
        go test -count=1 ./...
      '';
    }
  );

  # The binary starts, and carries the injected build information.
  cli-smoke = runCommand "icmpengine-cli-smoke" { nativeBuildInputs = [ icmpengine ]; } ''
    icmpengine --version | tee version.txt
    grep -q 'commit: nix' version.txt
    rc=0
    icmpengine -help > help.txt 2>&1 || rc=$?
    [ "$rc" -le 2 ] && [ -s help.txt ]
    touch $out
  '';
}

# nix/load/default.nix
#
# The load harness (bench/load) and its collector (bench/blackbox):
#
#   load           `nix run .#load -- experiment NAME`: the checkout's scripts
#                  with the flake's Go and tools, so that every machine builds
#                  the same binaries. The lab hosts are reached over ssh.
#   load-test      both modules' go vet and tests under the race detector, and
#                  shellcheck of the scripts. Touches no host.
#   load-args      load's argument table
#
{
  lib,
  runCommand,
  writeShellApplication,
  mkGoCheck,
  loadVendoredSource,
  src,
  go,
  gcc,
  bash,
  coreutils,
  curl,
  diffutils,
  findutils,
  gawk,
  gitMinimal,
  gnugrep,
  gnused,
  goperf,
  jq,
  openssh,
  rsync,
  shellcheck,
}:
let
  load = writeShellApplication {
    name = "load";
    runtimeInputs = [
      go
      bash
      coreutils
      curl
      diffutils
      findutils
      gawk
      gitMinimal
      gnugrep
      gnused
      goperf # benchstat, for microbench
      jq
      openssh
      rsync
    ];
    meta.description = "Run the bench/load harness of this checkout on the lab hosts";
    text = builtins.readFile ./load.bash;
  };

  # name | category | description | expected exit | expected output | arguments
  argumentRows = ''
    list|positive|the experiments|0|latency-jitter|list
    dry_run|positive|a script gets its arguments|0|BUILD=shards ENGINE_REF=|experiment latency-jitter --dry-run
    script_fails|negative|a script's exit status is passed on|1|no experiment nope|experiment nope
    unknown|negative|an unknown command|2|usage:|bogus
    path|corner|a script that is not a command|2|usage:|lib
    none|boundary|no command|2|usage:|
    not_built|corner|ieload before a build|1|load build|ieload matrix
  '';
in
{
  inherit load;

  load-test = mkGoCheck {
    name = "load-test";
    vendoredSource = loadVendoredSource;
    dir = "bench/load";
    tools = [
      bash
      gcc
      shellcheck
    ];
    script = ''
      # The tests check that every experiment has its document.
      mkdir -p $ROOT/docs && cp -r ${src}/docs/experiments $ROOT/docs/
      go vet ./...
      CGO_ENABLED=1 go test -race -count=1 ./...
      shellcheck -x ./*.sh
      cd $ROOT/bench/blackbox
      export GOFLAGS= # it has no dependencies
      go vet ./...
      CGO_ENABLED=1 go test -race -count=1 ./...
    '';
  };

  load-args = runCommand "icmpengine-load-args" { nativeBuildInputs = [ load ]; } ''
    cp -r ${src}/bench . && chmod -R +w bench
    while IFS='|' read -r name category description expected output args; do
      [ -n "$name" ] || continue
      read -ra argv <<< "$args"
      rc=0
      load "''${argv[@]}" > out.txt 2>&1 || rc=$?
      echo "$category: $name: $description; expected: exit $expected; got: exit $rc"
      [ "$rc" -eq "$expected" ] && grep -qF -- "$output" out.txt || { cat out.txt; exit 1; }
    done <<'ROWS'
    ${lib.concatMapStrings (row: row + "\n") (lib.splitString "\n" argumentRows)}ROWS
    touch $out
  '';
}

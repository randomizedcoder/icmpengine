# nix/checks/pgo-applied.nix
#
# checks.pgo-applied: when cmd/icmpengine/default.pgo exists, the default
# binary was really built with it; the -nopgo one never is. The profile is
# not tracked in git (`nix run .#pgo-profile` writes it), so a clean checkout
# has none and both binaries must then be without. `go build` applies the
# file silently, and silently does nothing when it is renamed or filtered out
# of the source (nix/lib/goSource.nix); the build settings the linker records
# are where it shows.
#
{
  lib,
  runCommand,
  go,
  gnugrep,
  icmpengine,
  tests,
}:
runCommand "icmpengine-pgo-applied"
  {
    nativeBuildInputs = [
      go
      gnugrep
    ];
  }
  ''
    mkdir -p $out
    go version -m ${icmpengine}/bin/icmpengine > $out/pgo.txt
    go version -m ${tests.icmpengine-nopgo}/bin/icmpengine > $out/nopgo.txt

    grep -- '-pgo=' $out/pgo.txt || true
    ${
      if builtins.pathExists ../../cmd/icmpengine/default.pgo then
        ''
          echo "positive: icmpengine, profile present; expected: a -pgo= build setting naming default.pgo"
          grep -qE -- '-pgo=.*default\.pgo$' $out/pgo.txt
        ''
      else
        ''
          echo "negative: icmpengine, no profile in the source; expected: no -pgo= build setting naming a profile"
          ! grep -qE -- '-pgo=.*\.pgo' $out/pgo.txt
        ''
    }

    echo "negative: icmpengine-nopgo; expected: no -pgo= build setting naming a profile"
    ! grep -qE -- '-pgo=.*\.pgo' $out/nopgo.txt
  ''

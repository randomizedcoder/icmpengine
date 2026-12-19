# nix/tests/pgo.nix
#
# Profile-guided optimisation of the CLI, from a load on loopback:
#
#   nix run .#pgo-profile    ping 2,000 loopback addresses with the build
#                            that has no PGO, under the CPU profiler, and
#                            write cmd/icmpengine/default.pgo
#   nix run .#pgo-compare    the same load on the builds without and with
#                            PGO, alternately; CPU time per packet through
#                            benchstat
#
# `go build` applies default.pgo from the main package's directory on its
# own, so packages.icmpengine is the PGO build as soon as the file exists
# and packages.icmpengine-nopgo (-pgo=off) is the one without.
#
# The load needs ping sockets, which the build sandbox does not have, so
# checks.test-pgo-args covers what it can: the argument table below, through
# --dry-run.
#
{
  lib,
  runCommand,
  writeShellApplication,
  icmpengine,
  go,
  goperf,
  coreutils,
  gnugrep,
  gnused,
  bc,
  time,
}:
let
  icmpengine-nopgo = icmpengine.override { pgo = false; };

  mk =
    mode: description:
    writeShellApplication {
      name = "pgo-${mode}";
      runtimeInputs = [
        go
        goperf
        coreutils
        gnugrep
        gnused
        bc
        time
      ];
      meta = { inherit description; };
      text = ''
        MODE=${mode}
        NOPGO_BIN=${lib.getExe icmpengine-nopgo}
        PGO_BIN=${lib.getExe icmpengine}
      ''
      + builtins.readFile ./pgo.bash;
    };

  pgo-profile = mk "profile" "Capture cmd/icmpengine/default.pgo from a loopback load (--help)";
  pgo-compare = mk "compare" "Compare the builds without and with PGO under a loopback load (--help)";

  # name | category | description | expected exit | command and arguments |
  # a fixed string the output must contain (may be empty)
  argumentRows = ''
    profile_defaults|positive|pgo-profile with its defaults|0|pgo-profile --dry-run|targets=2000 count=600 interval=100ms duration=60s runs=3 output=cmd/icmpengine/default.pgo
    compare_defaults|positive|pgo-compare with its defaults|0|pgo-compare --dry-run|targets=2000 count=300 interval=100ms duration=30s count=10
    small_load|positive|10 targets, 5 a second for 2s|0|pgo-profile --targets 10 --rate 5 --duration 2s --dry-run|targets=10 count=10 interval=200ms
    duration_plain|positive|--duration without the s|0|pgo-compare --duration 2 --dry-run|duration=2s
    interval_micro|boundary|a rate that does not divide a millisecond|0|pgo-profile --rate 3 --duration 1 --dry-run|interval=333333us
    one_target|boundary|one target is the first IPv4 address|0|pgo-profile --targets 1 --dry-run|target 127.1.0.0
    two_targets|boundary|the second of two targets is ::1|0|pgo-profile --targets 2 --dry-run|target ::1
    octet_carry|boundary|258 targets carry into the third octet|0|pgo-profile --targets 258 --dry-run|target 127.1.1.0
    count_at_limit|boundary|65535 packets for each target, the most|0|pgo-profile --rate 1 --duration 65535 --dry-run|count=65535
    count_over_limit|boundary|65540 packets for each target|2|pgo-profile --rate 10 --duration 6554s|the most is 65535
    targets_at_limit|boundary|65537 targets, the most|0|pgo-profile --targets 65537 --dry-run|target 127.1.255.255
    targets_over_limit|boundary|65538 targets|2|pgo-profile --targets 65538|at most 65537
    targets_zero|negative|--targets 0|2|pgo-profile --targets 0|positive integer
    targets_text|negative|--targets is not a number|2|pgo-profile --targets many|positive integer
    rate_zero|negative|--rate 0|2|pgo-compare --rate 0|positive integer
    duration_text|negative|--duration is not whole seconds|2|pgo-compare --duration 1m|whole seconds
    runs_zero|negative|pgo-profile --runs 0|2|pgo-profile --runs 0|positive integer
    count_zero|negative|pgo-compare --count 0|2|pgo-compare --count 0|positive integer
    runs_on_compare|negative|--runs belongs to pgo-profile|2|pgo-compare --runs 2|unknown argument
    unknown|negative|an unknown argument|2|pgo-profile --bogus|unknown argument
    output_no_value|corner|--output without its value|2|pgo-profile --output|needs a value
    help|corner|--help prints the usage|2|pgo-compare --help|usage: pgo-compare
  '';
in
{
  inherit pgo-profile pgo-compare icmpengine-nopgo;

  pgo-args =
    runCommand "icmpengine-test-pgo-args"
      {
        nativeBuildInputs = [
          pgo-profile
          pgo-compare
          coreutils
          gnugrep
        ];
      }
      ''
        mkdir -p $out
        while IFS='|' read -r name category description expected command want; do
          [ -n "$name" ] || continue
          read -ra argv <<< "$command"
          rc=0
          "''${argv[@]}" > $out/$name.log 2>&1 || rc=$?
          echo "$category: $name: $description; expected: exit $expected; got: exit $rc"
          [ "$rc" -eq "$expected" ] || { cat $out/$name.log; exit 1; }
          if [ -n "$want" ] && ! grep -qF -- "$want" $out/$name.log; then
            echo "$name: the output lacks '$want'"; head -n 5 $out/$name.log; exit 1
          fi
        done <<'ROWS'
        ${lib.concatMapStrings (row: row + "\n") (lib.splitString "\n" argumentRows)}ROWS

        # corner: 2,000 targets are 2,000 different addresses, one of them ::1.
        pgo-profile --dry-run | grep '^target ' > $out/targets.txt
        total=$(wc -l < $out/targets.txt)
        unique=$(sort -u $out/targets.txt | wc -l)
        v6=$(grep -c ':' $out/targets.txt)
        echo "corner: 2000 targets; expected: 2000 unique, 1 IPv6; got: $total, $unique unique, $v6 IPv6"
        [ "$total" -eq 2000 ] && [ "$unique" -eq 2000 ] && [ "$v6" -eq 1 ]
      '';
}

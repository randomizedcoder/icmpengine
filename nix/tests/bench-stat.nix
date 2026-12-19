# nix/tests/bench-stat.nix
#
# `nix run .#bench-stat`: the benchmarks run N times, summarised by benchstat
# and profiled, so a change can be compared with a baseline:
#
#   git stash; nix run .#bench-stat -- --output /tmp/before --bench Tracker
#   git stash pop; nix run .#bench-stat -- --output /tmp/after --bench Tracker --baseline /tmp/before
#
# checks.test-bench-smoke runs every benchmark once through it, so a
# benchmark that no longer builds or fails is caught, and walks the argument
# table below.
#
{
  lib,
  writeShellApplication,
  mkGoCheck,
  go,
  goperf,
  coreutils,
  gnugrep,
  vendoredSource,
}:
let
  bench-stat = writeShellApplication {
    name = "bench-stat";
    runtimeInputs = [
      go
      goperf
      coreutils
      gnugrep
    ];
    meta.description = "Run the benchmarks N times with benchstat and pprof (--help)";
    text = ''
      SOURCE=${vendoredSource}
    ''
    + builtins.readFile ./bench-stat.bash;
  };

  # name | category | description | expected exit | arguments
  # SMOKE is the smoke run's directory, OUT a scratch directory, PROFILE
  # cmd/icmpengine/default.pgo. That file is not tracked in git, so a row
  # that names it is skipped when the source has none.
  argumentRows = ''
    baseline_dir|positive|--baseline names a run directory|0|--bench ParseICMPEchoReply$ --count 1 --benchtime 1x --no-profile --baseline SMOKE --output OUT/a
    baseline_file|positive|--baseline names a bench.txt|0|--bench ParseICMPEchoReply$ --count 1 --benchtime 1x --no-profile --baseline SMOKE/bench.txt --output OUT/b
    pgo_off|positive|--pgo off builds without a profile|0|--bench ParseICMPEchoReply$ --count 1 --benchtime 1x --no-profile --pgo off --output OUT/e
    pgo_file|positive|--pgo names the CLI's profile|0|--bench ParseICMPEchoReply$ --count 1 --benchtime 1x --no-profile --pgo PROFILE --output OUT/f
    pgo_missing|negative|--pgo names nothing|2|--pgo /nonexistent
    pgo_no_value|corner|--pgo without its value|2|--pgo
    count_one|boundary|--count 1, the smallest|0|--bench ParseICMPEchoReply$ --count 1 --benchtime 1x --no-profile --output OUT/c
    count_zero|boundary|--count 0|2|--count 0
    count_negative|negative|--count -1|2|--count -1
    count_text|negative|--count is not a number|2|--count ten
    unknown|negative|an unknown argument|2|--bogus
    baseline_missing|negative|--baseline names nothing|2|--baseline /nonexistent
    baseline_empty_dir|negative|--baseline names a directory with no bench.txt|2|--baseline OUT
    no_match|negative|--bench matches no benchmark|1|--bench NoSuchBenchmark --count 1 --no-profile --output OUT/d
    output_no_value|corner|--output without its value|2|--output
    baseline_no_value|corner|--baseline without its value|2|--baseline
    help|corner|--help prints the usage|2|--help
  '';
in
{
  inherit bench-stat;

  bench-smoke = mkGoCheck {
    name = "test-bench-smoke";
    inherit vendoredSource;
    tools = [
      bench-stat
      gnugrep
      coreutils
    ];
    script = ''
      mkdir -p $out
      bench-stat --count 1 --benchtime 1x --output $out/smoke > $out/smoke.log 2>&1 \
        || { cat $out/smoke.log; exit 1; }
      for f in bench.txt benchstat.txt cpu-top.txt heap-top.txt manifest.txt cpu.pprof mem.pprof; do
        [ -s $out/smoke/$f ] || { echo "smoke run wrote no $f" >&2; exit 1; }
      done
      grep -q '^go=go1' $out/smoke/manifest.txt
      echo "$(grep -c '^Benchmark' $out/smoke/bench.txt) benchmarks ran once"

      scratch=$(mktemp -d)
      while IFS='|' read -r name category description expected args; do
        [ -n "$name" ] || continue
        args=''${args//SMOKE/$out/smoke}
        if [[ $args == *PROFILE* ]] && [ ! -e "$ROOT/cmd/icmpengine/default.pgo" ]; then
          echo "$category: $name: $description; skipped: the source has no default.pgo"
          continue
        fi
        args=''${args//PROFILE/$ROOT/cmd/icmpengine/default.pgo}
        read -ra argv <<< "''${args//OUT/$scratch}"
        rc=0
        bench-stat "''${argv[@]}" > $out/args-$name.log 2>&1 || rc=$?
        echo "$category: $name: $description; expected: exit $expected; got: exit $rc"
        [ "$rc" -eq "$expected" ] || { cat $out/args-$name.log; exit 1; }
      done <<'ROWS'
      ${lib.concatMapStrings (row: row + "\n") (lib.splitString "\n" argumentRows)}ROWS
      grep -q 'vs base' $scratch/a/benchstat.txt
      grep -q 'vs base' $scratch/b/benchstat.txt
    '';
  };
}

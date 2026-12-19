# nix/quality-report/default.nix
#
# Every static-analysis tool in one markdown report. It runs the commands of
# checks/tools.nix, the ones the gating checks run, plus govulncheck and the
# tests; a finding is reported, never fatal.
#
#   nix build .#quality-report   result/quality-report.md, result/raw/<tool>.out
#   nix run .#quality-report     prints the report
#
{
  lib,
  runtimeShell,
  coreutils,
  findutils,
  gnugrep,
  govulncheck,
  mkGoCheck,
  checkTools,
  vulndbIndex,
  src,
  vendoredSource,
}:
let
  run = lib.concatMapAttrsStringSep "" (
    name: tool: "runtool ${name} ${lib.escapeShellArg tool.script}\n"
  );
  goTools = checkTools.go // {
    govulncheck = {
      tools = [ govulncheck ];
      script = "govulncheck -db file://${vulndbIndex} ./...";
    };
    # The socket tests skip in the sandbox (as checks.test-go-unit).
    go-test.script = ''go test -count=1 -coverprofile="$RAW/coverage.out" ./...'';
  };
  tools = goTools // checkTools.tree;
in
(mkGoCheck {
  name = "quality-report";
  inherit vendoredSource;
  tools = lib.concatMap (tool: tool.tools or [ ]) (lib.attrValues tools) ++ [
    coreutils
    findutils
    gnugrep
  ];
  script = ''
    set +e
    RAW=$(mktemp -d)

    # runtool <name> <command>: keep the output and the exit code; a failing
    # tool never stops the report.
    runtool() {
      (eval "$2") > "$RAW/$1.out" 2>&1
      echo "$1=$?" >> "$RAW/exit-codes.txt"
    }
    getrc() { grep -m1 "^$1=" "$RAW/exit-codes.txt" | cut -d= -f2; }

    ${run goTools}
    go tool cover -func="$RAW/coverage.out" > "$RAW/coverage.out.txt" 2>&1
    coverage=$(tail -n 1 "$RAW/coverage.out.txt" | awk '{print $NF}')

    # The Nix files are not in the vendored tree; these need the repository.
    cp -r ${src} "$HOME/tree" && chmod -R +w "$HOME/tree" && cd "$HOME/tree"
    ${run checkTools.tree}
    cd "$ROOT"

    mkdir -p $out/raw $out/bin
    cp -r "$RAW"/. $out/raw/
    {
      echo "# icmpengine — code quality report"
      echo
      echo "Tool versions: go \`$(go version | awk '{print $3}')\`,"
      echo "golangci-lint \`$(golangci-lint version 2>&1 | head -1 | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)\`,"
      echo "gosec \`$(gosec -version 2>&1 | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)\`."
      echo
      echo "Sandbox statement coverage: **''${coverage:-unknown}** (socket paths run in the microVMs and are not counted)."
      echo
      echo "| Tool | Result |"
      echo "| --- | --- |"
      for t in ${toString (lib.attrNames tools)}; do
        if [ "$(getrc "$t")" = 0 ]; then echo "| $t | ✅ pass |"; else echo "| $t | ⚠️ findings |"; fi
      done
      echo
      echo "> The golangci-lint tiers are quick (Tier 0), standard (Tier 1) and perf, all"
      echo "> gating, and comprehensive (Tier 2, non-gating). Full per-tool output is under \`raw/\`."
      echo
      for t in ${toString (lib.attrNames tools)}; do
        if [ "$(getrc "$t")" != 0 ]; then
          echo "## $t findings"
          echo
          echo '```'
          tail -n 60 "$RAW/$t.out"
          echo '```'
          echo
        fi
      done
    } > $out/quality-report.md

    cat > $out/bin/quality-report <<EOF
    #!${runtimeShell}
    exec ${coreutils}/bin/cat $out/quality-report.md
    EOF
    chmod +x $out/bin/quality-report
  '';
}).overrideAttrs
  {
    meta = {
      description = "Print the aggregated static-analysis quality report";
      mainProgram = "quality-report";
    };
  }

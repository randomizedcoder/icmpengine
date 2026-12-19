# nix/checks/govulncheck.nix
#
# Known vulnerabilities reachable from icmpengine's code, by govulncheck
# against an offline snapshot of the Go vulnerability database
# (nix/lib/vulndb.nix), so the check is pure and changes only when the code,
# the toolchain or the snapshot does.
#
# One scan per Go module: the library, and cmd/icmpengine (which brings in
# the CLI-only deps: Prometheus client, pkg/profile). A finding the code
# reaches fails the build unless it is listed in `accepted`; a finding in a
# required module the code never calls is reported but does not fail.
#
# The snapshot ages; `nix run .#govulncheck-fresh` checks the working tree
# against the live database, and `nix flake update vulndb` brings what it
# finds into this check.
{
  lib,
  mkGoCheck,
  govulncheck,
  jq,
  vulndbIndex,
  cmdVendoredSource,
  goModules,
}:

let
  # Reachable findings accepted for now, each with why and what removes it.
  # An entry is a known exposure, not a suppression; keep this empty if you can.
  accepted = { };
  acceptedJSON = builtins.toJSON (builtins.attrNames accepted);
in
mkGoCheck {
  name = "govulncheck";
  vendoredSource = cmdVendoredSource;
  tools = [
    govulncheck
    jq
  ];
  script = ''
    mkdir -p $out
    # Text report for people, JSON stream for the gate. A finding is reachable
    # when its trace starts at a function.
    scan() {
      (cd "$dir" && govulncheck -db file://${vulndbIndex} ./... > "$out/$name.txt" 2>&1) || true
      (cd "$dir" && govulncheck -db file://${vulndbIndex} -format json ./...) > "$out/$name.json"
      jq -r 'select(.finding and .finding.trace[0].function) | .finding.osv' \
        "$out/$name.json" | sort -u > "$out/$name.reachable"
    }
    ${lib.concatStrings (
      lib.mapAttrsToList (suffix: m: ''
        name=govulncheck${suffix} dir=${m.dir} scan
      '') goModules
    )}

    echo '${acceptedJSON}' | jq -r '.[]' | sort -u > accepted
    sort -u $out/*.reachable > reachable
    comm -23 reachable accepted > $out/unaccepted
    comm -13 reachable accepted > $out/stale

    cat $out/*.txt
    if [ -s $out/stale ]; then
      echo "accepted but no longer reachable, remove from nix/checks/govulncheck.nix:"
      cat $out/stale
    fi
    if [ -s $out/unaccepted ]; then
      echo "FAIL: reachable vulnerabilities not in the accepted list:"
      cat $out/unaccepted
      exit 1
    fi
  '';
}

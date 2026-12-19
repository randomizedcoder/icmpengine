# nix/lib/vulndb.nix
#
# The Go vulnerability database in the layout `govulncheck -db file://…`
# reads, built from the `vulndb` flake input (github:golang/vulndb), so the
# scan runs offline in the sandbox. `nix flake update vulndb` refreshes it.
#
#   ID/GO-*.json        one OSV entry per vulnerability
#   index/db.json       {"modified": the snapshot's date}
#   index/modules.json  module path -> the IDs affecting it
#   index/vulns.json    every ID with its aliases
#
{
  runCommand,
  jq,
  vulndb,
}:
let
  # The input's commit date, as RFC 3339 (lastModifiedDate is YYYYMMDDHHMMSS).
  d = vulndb.lastModifiedDate;
  part = builtins.substring;
  snapshot = "${part 0 4 d}-${part 4 2 d}-${part 6 2 d}T${part 8 2 d}:${part 10 2 d}:${part 12 2 d}Z";
in
runCommand "go-vulndb" { nativeBuildInputs = [ jq ]; } ''
  mkdir -p $out/ID $out/index
  cp ${vulndb}/data/osv/GO-*.json $out/ID/
  count=$(ls $out/ID | wc -l)
  if [ "$count" -lt 1000 ]; then
    echo "go-vulndb: only $count entries in data/osv; the layout changed?" >&2
    exit 1
  fi
  jq -cn --arg m ${snapshot} '{modified: $m}' > $out/index/db.json
  jq -cs 'map({id, modified, aliases: (.aliases // [])})' $out/ID/*.json > $out/index/vulns.json
  jq -cs '
    [ .[] as $v | ($v.affected // [])[] | {path: .package.name, id: $v.id, modified: $v.modified} ]
    | group_by(.path)
    | map({path: .[0].path, vulns: (map({id, modified}) | unique_by(.id))})
  ' $out/ID/*.json > $out/index/modules.json
  echo "go-vulndb: $count entries, $(jq length $out/index/modules.json) modules, modified ${snapshot}"
''

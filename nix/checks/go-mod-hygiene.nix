# nix/checks/go-mod-hygiene.nix
#
# Keeps the library's dependency graph small. cmd/icmpengine was split into
# its own module so that importing the library does not pull in the CLI's
# dependencies; this fails if any of them reappear in the library module.
#
# Read from vendor/modules.txt, which is exactly the module set `go mod
# vendor` resolved for the library (`go list -m all` refuses -mod=vendor, and
# the sandbox has no module cache for -mod=mod). The same list is checked
# against the library's non-test import graph with `go list -deps`.
#
{
  mkGoCheck,
  vendoredSource,
}:

let
  # CLI-only modules: metrics endpoint, profiling, and the old command runner.
  forbidden = [
    "github.com/prometheus/"
    "github.com/pkg/profile"
    "github.com/go-cmd/"
  ];
  pattern = builtins.concatStringsSep "|" (map (m: "^# ${m}") forbidden);
  depPattern = builtins.concatStringsSep "|" (map (m: "^${m}") forbidden);
in
mkGoCheck {
  name = "go-mod-hygiene";
  inherit vendoredSource;
  script = ''
    bad=0
    if grep -E '${pattern}' vendor/modules.txt; then
      echo "go-mod-hygiene: CLI-only module(s) above are in the library's go.mod;" >&2
      echo "                they belong in cmd/icmpengine/go.mod." >&2
      bad=1
    fi
    if go list -deps . | grep -E '${depPattern}'; then
      echo "go-mod-hygiene: the library imports the CLI-only package(s) above." >&2
      bad=1
    fi
    [ "$bad" -eq 0 ]
    echo "go-mod-hygiene: library module has $(grep -c '^# ' vendor/modules.txt) module(s), none CLI-only"
  '';
}

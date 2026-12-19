# nix/lib/go.nix
#
# The two Go toolchains, picked out of nixpkgs:
#
#   go       the latest stable release, for binaries, checks, tests and the
#            dev shell alike. That is nixpkgs' Go, moved up to
#            settings.goStable while nixpkgs is behind it.
#   goFloor  the oldest supported release: nixpkgs' Go of the series that
#            go.mod's `go` line names, which checks.go-floor tests with. While
#            nixpkgs has not reached the patch release go.mod asks for, that
#            is `go` itself.
#
{
  lib,
  pkgs,
  fetchurl,
  src,
  settings,
}:
let
  inherit (settings) goStable;
  floor = builtins.match ".*\ngo (([0-9]+)\\.([0-9]+)[0-9.]*).*" (
    builtins.readFile (src + "/go.mod")
  );
  floorVersion = lib.head floor;
  series = pkgs."go_${lib.concatStringsSep "_" (lib.tail floor)}";
in
rec {
  go =
    if lib.versionOlder pkgs.go.version goStable.version then
      pkgs.go.overrideAttrs {
        inherit (goStable) version;
        src = fetchurl {
          url = "https://go.dev/dl/go${goStable.version}.src.tar.gz";
          inherit (goStable) hash;
        };
      }
    else
      pkgs.go;

  goFloor =
    if lib.versionOlder series.version floorVersion then
      assert lib.assertMsg (lib.versionAtLeast go.version floorVersion)
        "go.mod asks for Go ${floorVersion}; set goStable in nix/settings.nix to it";
      go
    else
      series;
}

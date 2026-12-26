# nix/lib/goModules.nix
#
# The Go source with its dependencies vendored, so everything builds offline:
#
#   vendoredSource     the library (root) module with vendor/ populated
#   cmdVendoredSource  the same tree with cmd/icmpengine/vendor/ populated too
#   loadVendoredSource the same tree with bench/load/vendor/ populated too, for
#                      the load harness's tests
#   goModules          the two modules, by the suffix their per-module checks
#                      carry: where each is, and the tree that builds it
#
# cmd/icmpengine and bench/load are their own modules and reach the library through
# `replace => ../..`, so `go mod vendor` copies the library into the vendor
# tree. That copy is dropped from the fixed-output derivation, so their
# hashes move only when their dependencies do, and the current
# library sources are copied in here instead. The binary (nix/package.nix),
# the checks and the tests all build from these two trees.
#
{
  buildGoModule,
  runCommand,
  goSrc,
  settings,
}:
let
  library = "github.com/randomizedcoder/icmpengine";

  # Only `.goModules` (the fixed-output vendor tree) of these is ever built.
  modules =
    args:
    (buildGoModule (
      {
        version = "vendored";
        src = goSrc;
        doCheck = false;
      }
      // args
    )).goModules;

  libModules = modules {
    pname = "icmpengine";
    inherit (settings) vendorHash;
  };
  # A module that replaces the library with ../..
  outerModules =
    pname: modRoot: vendorHash:
    modules {
      inherit pname modRoot vendorHash;
      overrideModAttrs = _: { postInstall = "rm -rf $out/${library}"; };
    };
  cmdModules = outerModules "icmpengine-cmd" "cmd/icmpengine" settings.cmdVendorHash;
  loadModules = outerModules "icmpengine-load" "bench/load" settings.loadVendorHash;

  # vendoredSource with one more module's vendor/ in it.
  withVendor =
    name: modRoot: outer:
    runCommand name { } ''
      cp -r ${vendoredSource}/. $out
      chmod -R +w $out
      vendor=$out/${modRoot}/vendor
      cp -r ${outer} $vendor
      chmod -R +w $vendor
      mkdir -p $vendor/${library}
      find ${goSrc} -maxdepth 1 -name '*.go' -not -name '*_test.go' \
        -exec cp -t $vendor/${library} {} +
    '';

  vendoredSource = runCommand "icmpengine-vendored-source" { } ''
    cp -r ${goSrc}/. $out
    chmod -R +w $out
    cp -r ${libModules} $out/vendor
  '';
in
rec {
  inherit vendoredSource;
  cmdVendoredSource = withVendor "icmpengine-cmd-vendored-source" "cmd/icmpengine" cmdModules;
  loadVendoredSource = withVendor "icmpengine-load-vendored-source" "bench/load" loadModules;

  goModules = {
    "" = {
      dir = ".";
      inherit vendoredSource;
    };
    "-cmd" = {
      dir = "cmd/icmpengine";
      vendoredSource = cmdVendoredSource;
    };
  };
}

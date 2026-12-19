# nix/lib/goModules.nix
#
# The Go source with its dependencies vendored, so everything builds offline:
#
#   vendoredSource     the library (root) module with vendor/ populated
#   cmdVendoredSource  the same tree with cmd/icmpengine/vendor/ populated too
#   goModules          the two modules, by the suffix their per-module checks
#                      carry: where each is, and the tree that builds it
#
# cmd/icmpengine is its own module and reaches the library through
# `replace => ../..`, so `go mod vendor` copies the library into the vendor
# tree. That copy is dropped from the fixed-output derivation, so
# cmdVendorHash moves only when the CLI's dependencies do, and the current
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
  cmdModules = modules {
    pname = "icmpengine-cmd";
    vendorHash = settings.cmdVendorHash;
    modRoot = "cmd/icmpengine";
    overrideModAttrs = _: { postInstall = "rm -rf $out/${library}"; };
  };
in
rec {
  vendoredSource = runCommand "icmpengine-vendored-source" { } ''
    cp -r ${goSrc}/. $out
    chmod -R +w $out
    cp -r ${libModules} $out/vendor
  '';

  cmdVendoredSource = runCommand "icmpengine-cmd-vendored-source" { } ''
    cp -r ${vendoredSource}/. $out
    chmod -R +w $out
    vendor=$out/cmd/icmpengine/vendor
    cp -r ${cmdModules} $vendor
    chmod -R +w $vendor
    mkdir -p $vendor/${library}
    find ${goSrc} -maxdepth 1 -name '*.go' -not -name '*_test.go' \
      -exec cp -t $vendor/${library} {} +
  '';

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

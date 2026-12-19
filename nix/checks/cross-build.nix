# nix/checks/cross-build.nix
#
# Both modules compile for every settings.crossTargets pair with
# CGO_ENABLED=0, so the non-Linux stubs (*_other.go) keep building.
#
{
  lib,
  mkGoCheck,
  cmdVendoredSource,
  goModules,
  settings,
}:
mkGoCheck {
  name = "cross-build";
  vendoredSource = cmdVendoredSource;
  script = ''
    for target in ${toString settings.crossTargets}; do
      for dir in ${toString (lib.mapAttrsToList (_: m: m.dir) goModules)}; do
        echo "cross-build: $target $dir"
        (cd "$dir" && GOOS=''${target%/*} GOARCH=''${target#*/} go build -o /dev/null ./...)
      done
    done
  '';
}

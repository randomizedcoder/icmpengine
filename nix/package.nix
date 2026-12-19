# nix/package.nix
#
# The icmpengine CLI. Built offline from cmdVendoredSource (vendorHash = null:
# the vendor tree is already there), statically linked, in one of the
# variants in nix/settings.nix.
#
{
  lib,
  buildGoModule,
  cmdVendoredSource,
  settings,
  variant ? "default",
}:
let
  v = {
    ldflags = [
      "-s"
      "-w"
    ];
    stripAll = false;
  }
  // settings.variants.${variant};
  suffix = lib.optionalString (variant != "default") "-${variant}";

  # Build information for --version. Fixed, so the build is reproducible;
  # release builds outside Nix inject the real values the same way.
  tag = "0.0.0-nix";
  commit = "nix";
  date = "1970-01-01-00:00";
in
buildGoModule {
  pname = "icmpengine${suffix}";
  version = tag;

  src = cmdVendoredSource;
  modRoot = "cmd/icmpengine";
  vendorHash = null;
  subPackages = [ "." ];

  env.CGO_ENABLED = "0";
  inherit (settings) tags;
  ldflags = v.ldflags ++ [
    "-X main.tag=${tag}"
    "-X main.commit=${commit}"
    "-X main.date=${date}"
  ];

  # The tests run as their own checks (nix/tests), not once per variant.
  doCheck = false;

  # debug and default keep exactly what the Go linker wrote; stripped also
  # gets `strip --strip-all`.
  dontStrip = !v.stripAll;
  stripAllList = lib.optionals v.stripAll [ "bin" ];

  passthru = { inherit variant; };

  meta = {
    description = "Non-privileged ICMP ping engine (${variant} build)";
    homepage = "https://github.com/randomizedcoder/icmpengine";
    license = lib.licenses.mit;
    platforms = lib.platforms.linux;
    mainProgram = "icmpengine";
  };
}

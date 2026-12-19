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
  # false builds with -pgo=off: without the profile in
  # cmd/icmpengine/default.pgo, which `go build` otherwise applies on its
  # own (nix/tests/pgo.nix).
  pgo ? true,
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
  suffix =
    lib.optionalString (variant != "default") "-${variant}" + lib.optionalString (!pgo) "-nopgo";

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
  # buildGoModule's GOFLAGS argument collides with the env.GOFLAGS it sets.
  preBuild = lib.optionalString (!pgo) ''
    export GOFLAGS="$GOFLAGS -pgo=off"
  '';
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

  passthru = { inherit variant pgo; };

  meta = {
    description = "Non-privileged ICMP ping engine (${variant} build)";
    homepage = "https://github.com/randomizedcoder/icmpengine";
    license = lib.licenses.mit;
    platforms = lib.platforms.linux;
    mainProgram = "icmpengine";
  };
}

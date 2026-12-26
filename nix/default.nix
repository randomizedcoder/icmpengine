# nix/default.nix
#
# Everything the flake exports for one package set. The pieces live in a
# single scope: each file under ./nix is a function of the things it needs,
# by name, and callPackage supplies them from this scope or from nixpkgs.
#
#   src       the repository
#   microvm   the microvm.nix flake   (VM guests)
#   nixpkgs   the nixpkgs flake       (nixosSystem, for the guests)
#   vulndb    golang/vulndb's source  (offline govulncheck)
#
# This is the only file that handles `pkgs` as a whole; lib/go.nix and
# microvms/mkVm.nix also take it, to pick a Go by computed name and to hand
# it to NixOS.
#
{
  pkgs,
  src,
  microvm,
  nixpkgs,
  vulndb,
}:
let
  inherit (pkgs) lib;

  scope = lib.makeScope pkgs.newScope (
    self:
    let
      inherit (self) callPackage;
    in
    {
      inherit
        src
        microvm
        nixpkgs
        vulndb
        ;
      settings = import ./settings.nix;

      # Toolchain and sources.
      inherit (callPackage ./lib/go.nix { }) go goFloor;
      buildGoModule = pkgs.buildGoModule.override { inherit (self) go; };
      goSrc = callPackage ./lib/goSource.nix { };
      inherit (callPackage ./lib/goModules.nix { })
        vendoredSource
        cmdVendoredSource
        loadVendoredSource
        goModules
        ;
      vulndbIndex = callPackage ./lib/vulndb.nix { };

      # Builders.
      mkGoCheck = callPackage ./lib/mkGoCheck.nix { };
      stripEscapes = callPackage ./microvms/stripEscapes.nix { };
      mkVm = callPackage ./microvms/mkVm.nix { };
      mkVmCheck = callPackage ./microvms/mkVmCheck.nix { };

      # What gets built.
      icmpengine = callPackage ./package.nix { };
      formatter = callPackage ./formatter.nix { };
      checkTools = callPackage ./checks/tools.nix { };
      tests = callPackage ./tests { };
      loadHarness = callPackage ./load { };
      inherit (self.tests) fuzz-all testBinaries;
      quality-report = callPackage ./quality-report { };
      govulncheck-fresh = callPackage ./govulncheck-fresh.nix { };
    }
  );
  inherit (scope) callPackage settings tests;

  # The binary and its OCI image, once per build variant: icmpengine,
  # icmpengine-debug, oci-icmpengine, ...
  variants = lib.concatMapAttrs (
    variant: _:
    let
      icmpengine = scope.icmpengine.override { inherit variant; };
    in
    {
      ${icmpengine.pname} = icmpengine;
      "oci-${icmpengine.pname}" = callPackage ./oci.nix { inherit icmpengine; };
    }
  ) settings.variants;

  # microVM tests: KVM guests, x86_64 only.
  vms = lib.optionalAttrs pkgs.stdenv.hostPlatform.isx86_64 (callPackage ./microvms { });

  app = drv: {
    type = "app";
    program = lib.getExe drv;
    meta = { inherit (drv.meta) description; };
  };
in
{
  inherit (scope) formatter;

  packages =
    variants
    # Tier 2 lint: complexity, duplication, naming. Reports, not gates:
    # golangci-lint-comprehensive, golangci-lint-comprehensive-cmd.
    // lib.mapAttrs' (
      suffix: module:
      let
        name = "golangci-lint-comprehensive${suffix}";
      in
      lib.nameValuePair name (
        scope.mkGoCheck (module // scope.checkTools.go.golangci-lint-comprehensive // { inherit name; })
      )
    ) scope.goModules
    // {
      default = scope.icmpengine;
      inherit (tests) coverage fuzz-all icmpengine-nopgo;
      inherit (scope) quality-report;
      test-binaries = tests.testBinaries;
    };

  # callPackage adds `override` to the set it returns; keep the derivations.
  checks =
    lib.filterAttrs (_: lib.isDerivation) (callPackage ./checks { })
    // {
      test-go-unit = tests.go-unit;
      test-go-race = tests.go-race;
      test-fuzz = tests.fuzz;
      test-bench-smoke = tests.bench-smoke;
      test-pgo-args = tests.pgo-args;
      inherit (scope.loadHarness) load-test load-args;
    }
    // vms.checks or { };

  apps = lib.mapAttrs (_: app) (
    {
      default = scope.icmpengine;
      inherit (scope) quality-report govulncheck-fresh;
      inherit (scope.loadHarness) load;
      inherit (tests)
        fuzz-all
        bench
        bench-stat
        pgo-profile
        pgo-compare
        ;
    }
    // vms.apps or { }
  );

  devShells.default = callPackage ./devshell.nix { };
}

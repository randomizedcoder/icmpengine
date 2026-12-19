#
# flake.nix — icmpengine
#
# Thin orchestrator: inputs, systems and the overlay. Everything else is in
# ./nix (start at nix/default.nix). nix/README.md lists every target.
#
#   nix develop          dev shell
#   nix build            the icmpengine binary
#   nix flake check -L   every lint, test and microVM test
#   nix fmt              format *.nix and *.go
#
{
  description = "icmpengine — non-privileged ICMP echo request/reply engine";

  nixConfig = {
    extra-substituters = [ "https://microvm.cachix.org" ];
    extra-trusted-public-keys = [
      "microvm.cachix.org-1:oXnBc6hRE3eX5rSYdRyMYXnfzcCxC7yKPTbZXALsqys="
    ];
  };

  inputs = {
    # Every tool comes from here, and `nix flake update` moves them all. Go
    # comes from here too unless nix/settings.nix names a newer stable release.
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

    # microVM guests for the integration tests (nix/microvms).
    microvm = {
      url = "github:astro/microvm.nix";
      inputs.nixpkgs.follows = "nixpkgs";
    };

    # The Go vulnerability database, for the offline checks.govulncheck.
    vulndb = {
      url = "github:golang/vulndb";
      flake = false;
    };
  };

  outputs =
    {
      nixpkgs,
      microvm,
      vulndb,
      ...
    }:
    let
      inherit (nixpkgs) lib;
      perPkgs =
        pkgs:
        import ./nix {
          inherit
            pkgs
            microvm
            nixpkgs
            vulndb
            ;
          src = ./.;
        };
      perSystem = lib.genAttrs [ "x86_64-linux" "aarch64-linux" ] (
        system: perPkgs nixpkgs.legacyPackages.${system}
      );
      output = name: lib.mapAttrs (_: outputs: outputs.${name}) perSystem;
    in
    {
      packages = output "packages";
      checks = output "checks";
      apps = output "apps";
      devShells = output "devShells";
      formatter = output "formatter";

      # pkgs.icmpengine and pkgs.icmpengine-oci, built with the consumer's
      # own package set.
      overlays.default =
        final: _prev:
        let
          inherit (perPkgs final) packages;
        in
        {
          inherit (packages) icmpengine;
          icmpengine-oci = packages.oci-icmpengine;
        };
    };
}

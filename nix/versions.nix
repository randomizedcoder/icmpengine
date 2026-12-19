# nix/versions.nix
#
# Pinned tool versions for the icmpengine Nix flake.
#
# Single source of truth — every other module reads from here.
# Changing a version here propagates to dev shell, build derivations, and checks.
#
{ pkgs }:

{
  # Go toolchain used to build and check. go.mod's floor is `go 1.25.0` (the
  # oldest Go with testing/synctest and the floor of golang.org/x/net), so any
  # supported toolchain satisfies it.
  # nixpkgs unstable ships go_1_26; fall back to `go` (latest) if not.
  go = pkgs.go_1_26 or pkgs.go;

  # Static analysis
  golangci-lint = pkgs.golangci-lint;
  gosec = pkgs.gosec;
  nixfmt = pkgs.nixfmt;

  # Per-variant build configuration. mkGoBinary picks one by name.
  #
  # Reference: https://words.filippo.io/shrink-your-go-binaries-with-this-one-weird-trick/
  #
  #   debug    — plain `go build` output. Keeps the symbol table and DWARF
  #              debug info. Largest; works directly with delve.
  #   default  — `-ldflags "-s -w"`. Drops the symbol table (-s) and DWARF
  #              info (-w). ~25% smaller. Production default.
  #   stripped — default + binutils `strip`. Smallest.
  buildVariants = {
    debug = {
      extraLdflags = [ ];
      doStrip = false;
      tagSuffix = "-debug";
    };
    default = {
      extraLdflags = [
        "-s"
        "-w"
      ];
      doStrip = false;
      tagSuffix = "";
    };
    stripped = {
      extraLdflags = [
        "-s"
        "-w"
      ];
      doStrip = true;
      tagSuffix = "-stripped";
    };
  };

  # Static linking, no libc — icmpengine is pure Go.
  buildTags = [
    "netgo"
    "osusergo"
  ];
  cgoEnabled = false;

  # Go vendor hash of the root (library) module. Used by every Nix check that
  # needs deps in the sandbox (see nix/lib/goModules.nix). Update by running
  # `nix flake check` and pasting the `got:` value from the mismatch error.
  goVendorHash = "sha256-Lb0vnwYSMXy3OhRydXI3xfi14n7cgs9q+/bZ2gXqYA0=";

  # Go vendor hash of the cmd/icmpengine module (CLI-only deps: Prometheus
  # client, pkg/profile). Update via `nix build .#icmpengine`.
  cmdVendorHash = "sha256-oA5MskhuCBc1uiSQAhn2DP1xW6u/XqxgWc5e8uafm7I=";
}

# nix/formatter.nix
#
# `nix fmt`: treefmt over *.nix (nixfmt) and *.go (gofmt). checks.fmt runs
# this same derivation with --ci, so the formatter and its check cannot
# disagree.
#
{
  treefmt,
  nixfmt,
  go,
}:
treefmt.withConfig {
  runtimeInputs = [
    nixfmt
    go
  ];
  settings = {
    tree-root-file = "flake.nix";
    on-unmatched = "info";
    formatter = {
      nixfmt = {
        command = "nixfmt";
        includes = [ "*.nix" ];
      };
      gofmt = {
        command = "gofmt";
        options = [ "-w" ];
        includes = [ "*.go" ];
      };
    };
  };
}

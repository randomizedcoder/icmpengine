# nix/lib/goSource.nix
#
# The repository without the files no Go build or test reads: Markdown, Nix
# expressions, docs/, images, the flake lock, CI config, result links and the
# results of the load tests.
# Binaries, vendored sources, tests and the microVM guests are built from it,
# so a docs- or Nix-only change leaves them cached.
#
# Repo-wide checks (fmt, statix, deadnix) keep the full tree, since what
# they audit is the Nix code this filter drops.
{ lib, src }:
let
  root = toString src;
  topLevel = [
    "flake.lock"
    "docs"
    "nix"
    ".git"
    ".github"
    "Makefile"
    "bench/load/results"
    "bench/blackbox/results"
  ];
  droppedSuffixes = [
    ".md"
    ".nix"
    ".png"
  ];
  keep =
    path: type:
    let
      rel = lib.removePrefix "${root}/" (toString path);
      base = baseNameOf rel;
    in
    !(
      builtins.elem rel topLevel
      || (!(lib.hasInfix "/" rel) && lib.hasPrefix "result" base)
      || (type != "directory" && lib.any (s: lib.hasSuffix s base) droppedSuffixes)
    );
in
lib.cleanSourceWith {
  inherit src;
  filter = keep;
  name = "icmpengine-go-source";
}

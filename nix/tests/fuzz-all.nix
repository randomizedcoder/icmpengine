# nix/tests/fuzz-all.nix
#
# `nix run .#fuzz-all` (also on PATH in the dev shell): fuzz every Fuzz*
# target of the checkout in turn. FUZZTIME sets the time per target.
#
{
  lib,
  writeShellApplication,
  go,
  coreutils,
  findutils,
  gawk,
}:
writeShellApplication {
  name = "fuzz-all";
  runtimeInputs = [
    go
    coreutils
    findutils
    gawk
  ];
  meta.description = "Fuzz every Go fuzz target from the checkout (FUZZTIME, FUZZ_FILTER)";
  text = lib.removePrefix "#!/usr/bin/env bash\n" (builtins.readFile ./fuzz-all.bash);
}

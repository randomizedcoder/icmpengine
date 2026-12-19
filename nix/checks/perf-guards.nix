# nix/checks/perf-guards.nix
#
# checks.perf-guards: the compiler's view of the library's per-packet code.
# It fails on a bounds check in the files of settings.perfGuards.bceFiles and
# on a function of settings.perfGuards.inline that stopped being inlinable.
# $out keeps bce.txt, escape.txt and inline.txt for reading:
#
#   nix build .#checks.x86_64-linux.perf-guards && less result/escape.txt
#
{
  lib,
  mkGoCheck,
  vendoredSource,
  settings,
  bash,
  gnugrep,
  gnused,
  coreutils,
}:
mkGoCheck {
  name = "perf-guards";
  inherit vendoredSource;
  tools = [
    bash
    gnugrep
    gnused
    coreutils
  ];
  script = ''
    bash ${./perf-guards.bash} "$out" \
      ${lib.escapeShellArg (lib.concatLines settings.perfGuards.bceFiles)} \
      ${lib.escapeShellArg (lib.concatLines settings.perfGuards.inline)}
  '';
}

# nix/tests/fuzz.nix
#
# checks.test-fuzz: every fuzz target for a few seconds, enough to catch a
# target that no longer builds or crashes on its seed corpus.
#
{
  mkGoCheck,
  vendoredSource,
  fuzz-all,
}:
mkGoCheck {
  name = "test-fuzz";
  inherit vendoredSource;
  tools = [ fuzz-all ];
  script = ''
    mkdir -p $out/logs
    FUZZTIME=10s FUZZ_LOG_DIR=$out/logs fuzz-all
  '';
}

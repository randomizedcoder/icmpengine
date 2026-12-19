# nix/lib/mkGoCheck.nix
#
# One Go command sequence run offline over a vendored tree: the base of every
# Go check and test. `script` runs in `dir` of a writable copy; $ROOT is the
# top of that copy. Output goes to the build log (`nix build -L`); a script
# that wants to keep files writes them to $out.
#
{ runCommand, go }:
{
  name,
  vendoredSource,
  dir ? ".",
  tools ? [ ],
  # Override to test with another toolchain (checks.go-floor).
  toolchain ? go,
  script,
}:
runCommand "icmpengine-${name}" { nativeBuildInputs = [ toolchain ] ++ tools; } ''
  cp -r ${vendoredSource} ./icmpengine && chmod -R +w ./icmpengine
  export ROOT=$PWD/icmpengine
  cd $ROOT/${dir}
  export HOME=$(mktemp -d)
  export GOPATH=$HOME/go GOCACHE=$HOME/go-build
  export GOPROXY=off GOTOOLCHAIN=local GOFLAGS=-mod=vendor CGO_ENABLED=0
  ${script}
  [ -e $out ] || touch $out
''

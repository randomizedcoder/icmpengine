# nix/tests/default.nix
#
# Go tests that run in the build sandbox. The sandbox has no ping sockets, so
# the socket tests skip themselves here; they run for real in the microVM
# guests (../microvms), which fail on any skip.
#
{
  callPackage,
  gcc,
  mkGoCheck,
  vendoredSource,
}:
let
  test = name: args: mkGoCheck ({ inherit name vendoredSource; } // args);
in
{
  go-unit = test "test-go-unit" { script = "go test -count=1 ./..."; };

  go-race = test "test-go-race" {
    tools = [ gcc ];
    script = "CGO_ENABLED=1 go test -race -count=1 -timeout 5m ./...";
  };

  # Statement coverage of what the sandbox can run: a report, not a gate.
  coverage = test "coverage" {
    script = ''
      mkdir -p $out
      go test -count=1 -coverprofile=$out/coverage.out .
      go tool cover -func=$out/coverage.out > $out/func.txt
      go tool cover -html=$out/coverage.out -o $out/coverage.html
      tail -n 1 $out/func.txt
    '';
  };

  # Compiled test binaries for the VM guests, so nothing compiles in a guest.
  testBinaries = test "test-binaries" {
    tools = [ gcc ];
    script = ''
      mkdir -p $out/bin
      go test -c -o $out/bin/icmpengine.test .
      go test -c -tags vmtest -o $out/bin/icmpengine-vm.test .
      CGO_ENABLED=1 go test -c -race -o $out/bin/icmpengine-race.test .
    '';
  };

  fuzz-all = callPackage ./fuzz-all.nix { };
  fuzz = callPackage ./fuzz.nix { };
  bench = callPackage ./bench.nix { };
  inherit (callPackage ./bench-stat.nix { }) bench-stat bench-smoke;
  inherit (callPackage ./pgo.nix { })
    pgo-profile
    pgo-compare
    pgo-args
    icmpengine-nopgo
    ;
}

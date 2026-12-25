# nix/settings.nix
#
# The project's own knobs, as plain data. Tool versions are not here: they
# come from the nixpkgs input, and `nix flake update` moves them. Go is the
# one exception, below.
#
{
  # The latest stable Go (https://go.dev/dl). nixos-unstable can trail a
  # security release by weeks, so when its Go is older than this the flake
  # builds this release from source instead; once nixpkgs has caught up it
  # uses the nixpkgs one again. `hash` is the source tarball's sha256 from
  # https://go.dev/dl/?mode=json, through `nix hash convert --to sri`.
  goStable = {
    version = "1.27.5";
    hash = "sha256-cri6xmlmaxpycG8HA7q/iTbzFhg6/UzcR5rbKlmzR3k=";
  };

  # Vendor hashes of the Go modules (nix/lib/goModules.nix). After a
  # go.mod change, set the stale one to "" and build: Nix prints the new hash.
  vendorHash = "sha256-e5sz5/58nj6Q9RovsP+2rJeGL6C7WwszbePjQ28qajg=";
  cmdVendorHash = "sha256-OhLM0NWSXBx3VsyPoXkxw7IKMy10zXTY08INd8JVlPU=";
  loadVendorHash = "sha256-fxDz7cXP+aaWY7e4qjgvaPtnkT2mZLXu9ticIWTxtc8=";

  # Static linking, no libc — icmpengine is pure Go.
  tags = [
    "netgo"
    "osusergo"
  ];

  # Build variants of the binary and its OCI image: what each changes from
  # nix/package.nix's defaults (ldflags "-s -w", no strip).
  #   debug     plain `go build`: symbol table and DWARF kept, works with delve
  #   default   -ldflags "-s -w": both dropped, about 25% smaller
  #   stripped  default, then strip --strip-all: the smallest
  # The packages are icmpengine, icmpengine-debug and icmpengine-stripped;
  # the images are tagged latest, debug and stripped.
  variants = {
    debug.ldflags = [ ];
    default = { };
    stripped.stripAll = true;
  };

  # golangci-lint tiers, by check name; the configs sit at the repository
  # root. quick, standard and perf gate; comprehensive is a report
  # (nix build .#golangci-lint-comprehensive).
  lintTiers = {
    golangci-lint-perf = {
      config = ".golangci-perf.yml";
      timeout = "10m";
    };
    golangci-lint-quick = {
      config = ".golangci-quick.yml";
      timeout = "5m";
    };
    golangci-lint = {
      config = ".golangci.yml";
      timeout = "10m";
    };
    golangci-lint-comprehensive = {
      config = ".golangci-comprehensive.yml";
      timeout = "15m";
    };
  };

  # gosec rules excluded repo-wide (checks.go-sec and the quality report).
  #   G404  math/rand: FakeDrop simulates ping loss with non-crypto
  #         randomness, the only math/rand use
  #   G115  int -> uint16 of the CLI --count into an ICMP sequence number;
  #         cmd/icmpengine bounds --count to 0..65535 at startup, which
  #         gosec's flow analysis cannot see
  gosecExcludes = [
    "G404"
    "G115"
  ];

  # checks.perf-guards, on the library's per-packet code.
  #   bceFiles  files the compiler must leave no bounds check in, other than
  #             on lines marked `// bce:ok <reason>`
  #   inline    functions the compiler must be able to inline
  perfGuards = {
    bceFiles = [
      "ParseICMPEchoReply.go"
      "echopacket.go"
      "errqueue_linux.go"
      "icmperror.go"
      "receiver.go"
    ];
    inline = [
      "parseEchoReply"
      "ParseICMPEchoReply"
      "timeoutsInARowCalculator"
      "readErrBackoff"
      "sockaddrAddr"
      "(*echoPacket).withSeq"
      "foldSum"
      "(*Engine).debugOn"
      "(*daryExpiry).less"
      "(*daryExpiry).swap"
      "(*daryExpiry).peek"
    ];
  };

  # GOOS/GOARCH pairs checks.cross-build compiles both modules for.
  crossTargets = [
    "linux/amd64"
    "linux/arm64"
    "darwin/amd64"
    "darwin/arm64"
    "windows/amd64"
    "freebsd/amd64"
  ];
}

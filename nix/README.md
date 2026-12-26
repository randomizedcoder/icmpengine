# Nix builds, checks and VM tests

Run commands from the repository root. [flake.nix](../flake.nix) wires up the
packages, checks, apps and dev shell that [default.nix](default.nix) assembles.
Every tool comes from the locked `nixpkgs` input. Go is the latest stable
release: nixpkgs' Go, or the release named in `settings.goStable` while
nixos-unstable is behind it. The flake exports `x86_64-linux` and
`aarch64-linux`. The microVM checks exist on `x86_64-linux` only.

## Choose a workflow

| Goal | Command |
|---|---|
| Enter the dev shell | `nix develop` (prints a help screen) |
| Build the binary | `nix build .#icmpengine` (also `-debug`, `-stripped`) |
| Build the OCI image | `nix build .#oci-icmpengine && ./result \| docker load` |
| Run every check, including the VMs | `nix flake check -L` |
| Run the socket-free unit tests | `nix build .#checks.x86_64-linux.test-go-unit -L` |
| Run every VM test | `nix build .#checks.x86_64-linux.vm-all -L` |
| Run one VM test by hand, keeping the evidence | `nix run .#test-vm-topology-vm` |
| Fuzz every target | `FUZZTIME=30s nix run .#fuzz-all` |
| Run the benchmarks | `nix run .#bench` |
| Compare benchmarks with a baseline, with profiles | `nix run .#bench-stat -- --output /tmp/after --baseline /tmp/before` |
| Capture a profile to optimise the binary with | `nix run .#pgo-profile` (writes `cmd/icmpengine/default.pgo`, untracked) |
| Measure what that profile gains | `nix run .#pgo-compare -- --output /tmp/pgo` |
| Read the compiler's bounds-check, escape and inlining reports | `nix build .#checks.x86_64-linux.perf-guards && less result/escape.txt` |
| Get a coverage report | `nix build .#coverage && xdg-open result/coverage.html` |
| Get one report from every tool | `nix build .#quality-report && cat result/quality-report.md` |
| Run a load test on the lab hosts | `nix run .#load -- experiment NAME` ([runbook](../bench/load/README.md)) |
| Scan against the live vuln DB | `nix run .#govulncheck-fresh` |
| Format `*.nix` and `*.go` | `nix fmt` |

`.` is the Git view of the tree: tracked files (with their edits) only. Use
`path:.` to include untracked files while developing.

## Checks

`nix flake check` runs all of these. Each is also
`nix build .#checks.<system>.<name> -L`.

| Check | What it gates |
|---|---|
| `fmt` | `*.nix` (nixfmt) and `*.go` (gofmt) formatting; the same treefmt that `nix fmt` runs |
| `statix`, `deadnix` | Nix antipatterns ([statix.toml](../statix.toml)) and dead bindings |
| `go-vet`, `go-vet-cmd` | `go vet`, library and `cmd/icmpengine` module |
| `go-fix`, `go-fix-cmd` | no pending `go fix` modernisations (fix with `go fix -tags vmtest ./...` in the module) |
| `golangci-lint-quick`, `golangci-lint`, `golangci-lint-cmd` | Tier 0 and Tier 1 lint ([.golangci.yml](../.golangci.yml)) |
| `golangci-lint-perf`, `golangci-lint-perf-cmd` | performance lint ([.golangci-perf.yml](../.golangci-perf.yml)): struct padding, needless allocation and conversion |
| `perf-guards` | the per-packet files keep no bounds check, and the hot functions stay inlinable (`settings.perfGuards`) |
| `pgo-applied` | the binary is built with `cmd/icmpengine/default.pgo` when that file exists, and `icmpengine-nopgo` never is |
| `go-sec`, `go-sec-cmd` | gosec, exclusions in `settings.gosecExcludes` |
| `govulncheck` | reachable vulnerabilities, both modules, against the `vulndb` flake input |
| `go-mod-hygiene` | the library's dependency graph has none of the CLI-only modules (prometheus, pkg/profile, go-cmd) |
| `cross-build` | both modules build for linux, darwin, windows and freebsd with `CGO_ENABLED=0` |
| `go-floor` | `go vet` and the tests pass under the Go release series named in `go.mod` (1.26) |
| `cli-smoke` | the binary starts and reports its build information |
| `test-go-unit`, `test-go-race` | `go test ./...`, plain and under the race detector |
| `test-fuzz` | every `Fuzz*` target for 10s |
| `test-bench-smoke` | every benchmark runs once through `bench-stat`, and `bench-stat`'s argument table |
| `test-pgo-args` | the argument table of `pgo-profile` and `pgo-compare`, through `--dry-run` |
| `load-test` | `bench/load` and `bench/blackbox`: `go vet`, their tests under the race detector, shellcheck of the harness |
| `load-args` | the argument table of `nix run .#load` |
| `vm-*` | the microVM tests below |

Tier 2 lint (`nix build .#golangci-lint-comprehensive`, and `-cmd` for the CLI
module) and coverage are reports, not gates.

The Nix sandbox has no ping sockets, so the socket tests skip themselves in
the sandboxed test checks. They run for real in the VMs, where any skip is a
failure.

## Performance

Four things keep the per-packet path from regressing:
- **Allocation tests.** `TestHotPathAllocs` and `TestTrackerSteadyStateAllocs`
  ([perf_internal_test.go](../perf_internal_test.go)) pin the heap allocations
  of the per-packet code at zero: building and registering an echo request,
  parsing a reply, converting its peer address, `handleReply`, a reply or ICMP
  error nobody is waiting for, the interval timer, and one push + remove on
  each expiry backend. They run in `test-go-unit`.
- **`perf-guards`.** Compiles the library with `-gcflags=-m=2
  -d=ssa/check_bce/debug=1`. A bounds check in a guarded file fails the check
  unless its line ends in `// bce:ok <reason>`; so does a guarded function the
  compiler can no longer inline. `result/bce.txt`, `escape.txt` and
  `inline.txt` hold the whole package's reports.
- **`golangci-lint-perf`.** Wasted struct padding, growing slices, needless
  conversions and copies. `lint-perf` in the dev shell.
- **Fuzzing against references.** `FuzzExpiryTrackers` drives all six expiry
  backends and a map-and-scan model with one operation stream.
  `FuzzEchoPacket`, `FuzzParseEchoReplyDifferential` and `FuzzPeerAddr`
  compare the fast paths with the x/net, reflection and string code they
  replaced. `test-fuzz` gives each target 10s;
  `FUZZTIME=10m FUZZ_FILTER=Trackers nix run .#fuzz-all` digs.

To measure a change, run `bench-stat` before and after:

```
nix run .#bench-stat -- --output /tmp/before --bench 'Tracker|EngineFleet'
# ...change the code...
nix run .#bench-stat -- --output /tmp/after --bench 'Tracker|EngineFleet' --baseline /tmp/before
cat /tmp/after/benchstat.txt /tmp/after/cpu-top.txt
```

It runs each benchmark 10 times (`--count`), from the tracked files of the
flake, and writes `bench.txt`, `benchstat.txt`, CPU and heap profiles with
their top-40 tables, and a manifest.

### Profile-guided optimisation

`go build` applies `default.pgo` from a main package's directory, so once
`cmd/icmpengine/default.pgo` exists the binary (`nix build path:.#icmpengine`,
or `go build .` in `cmd/icmpengine`) is compiled with it.
`nix build .#icmpengine-nopgo` is the same build with `-pgo=off`.

The profile is not tracked in git: on the loopback load below it saved about
1% of CPU time per packet (30.90µs to 30.57µs), because most of that time is
syscalls and the Go scheduler. A clean checkout therefore builds without PGO.
Git ignores the file, so use `path:.` for Nix to see it.

```
nix run path:.#pgo-profile                       # capture; about 3 minutes
nix run path:.#pgo-compare -- --output /tmp/pgo  # both builds, 10 runs each; about 10 minutes
cat /tmp/pgo/benchstat.txt
```

- **The load.** Both ping 2,000 loopback addresses (`127.1.0.0` upward, and
  `::1`) 10 times a second each: 20,000 packets a second, none leaving the
  host. They need ping sockets (`net.ipv4.ping_group_range`), so they are
  apps, not checks. `--targets`, `--rate` and `--duration` change the load.
- **What the profile covers.** Loopback always answers, so the send and reply
  paths are profiled; timeouts and ICMP errors are not, and IPv6 is one target
  in 2,000. Only the default `dary` backend runs, so the other backends get
  no samples and no optimisation.
- **What `pgo-compare` measures.** User, system and total CPU time per packet.
  The interval fixes the packet rate, so wall time says nothing.
- **Refreshing.** Recapture after a change to the per-packet code. A stale
  profile is safe: Go matches it by function and line offset and ignores what
  no longer fits.
- **The benchmarks.** A library's test binary gets no profile.
  `nix run .#bench-stat -- --pgo cmd/icmpengine/default.pgo --baseline <run with --pgo off>`
  shows what the profile does to them.
- **Programs that import the library** are not optimised by this file: Go
  reads the profile of the main package being built. Profile your own program
  the same way, with its own `default.pgo`.

## microVM tests

[microvms/](microvms) boots small NixOS guests with
[microvm.nix](https://github.com/astro/microvm.nix) under qemu. The host's
`/nix/store` is shared read-only. A oneshot service runs prebuilt test binaries
(`nix build .#test-binaries`), prints `VMTEST_PASS <name>` or
`VMTEST_FAIL <name>` on the serial console, then powers the guest off. The
runner in [mkVmCheck.nix](microvms/mkVmCheck.nix) passes the check only when
the sentinel is present and no failure pattern (`--- FAIL`, `panic:`,
`DATA RACE`) appears.

| Check / app | Guest | Runs |
|---|---|---|
| `vm-suite` / `test-vm-suite-vm` | default kernel | the whole Go suite, then again under `-race` |
| `vm-topology` / `test-vm-topology-vm` | client, router and server namespaces ([topology.sh](microvms/topology.sh)) | `TestVMTopology*`: time exceeded, packet too big, unreachable, prohibit, blackhole, MTU boundaries, a mixed fleet |
| `vm-ipv4-only` / `test-vm-ipv4-only-vm` | `ipv6.disable=1` | `TestVMFamilies` in ipv4only mode |
| `vm-no-permission` / `test-vm-no-permission-vm` | `ping_group_range="1 0"` | `TestVMFamilies` in noperm mode |
| `vm-all` | — | all of the above |

Requirements and behaviour:
- **KVM.** microvm.nix starts qemu with `-enable-kvm`, and the checks declare
  `requiredSystemFeatures = [ "kvm" ]`: a host without `/dev/kvm` cannot run
  the guests. On such a host, build the other checks by name instead of
  `nix flake check`.
- **Caching.** A passing check is cached by its inputs. The guests are built
  from the filtered source in [lib/goSource.nix](lib/goSource.nix), so edits to
  docs or `*.nix` don't rerun them.
- **Evidence.** The check's `$out` holds `serial.log` and `summary.txt`. The
  app writes them to `${XDG_CACHE_HOME:-~/.cache}/icmpengine-vm/<name>/<UTC time>/`
  and keeps the last 5 runs (`--keep=N` to change that).
- **Topology addresses.** Client 192.0.2.0/24 and 2001:db8:1::/64, server
  198.51.100.0/24 and 2001:db8:2::/64 behind a 1280-byte MTU link. The router
  answers 203.0.113.1/.2/.3 (and 2001:db8:3::1/2/3) with unreachable,
  prohibit and blackhole. The router's ICMP rate limits and
  `net.ipv4.route.error_cost` are zeroed so error counts are deterministic.

## Updating

| What | How |
|---|---|
| Every tool, and Go when nixpkgs has the latest | `nix flake update nixpkgs` |
| Go, ahead of nixpkgs | set `goStable` in [settings.nix](settings.nix) to the new release and its source hash (`curl -s 'https://go.dev/dl/?mode=json'`, then `nix hash convert --hash-algo sha256 --to sri <sha256>`). Go is then built from source, a few minutes once. When nixpkgs ships that release or newer, the flake uses nixpkgs' Go again |
| Vulnerability database | `nix flake update vulndb` |
| Everything at once | `nix flake update` |
| Go dependencies | after changing a `go.mod`, set `vendorHash` (library), `cmdVendorHash` (CLI) or `loadVendorHash` (`bench/load`) in [settings.nix](settings.nix) to `""`, run `nix build`, and paste the hash from the error |
| The Go floor | change the `go` line in both `go.mod` files; `go-floor` reads it from there |

When `govulncheck` fails after an update, the fix is usually a newer Go
(`nix flake update nixpkgs`) or a dependency bump. A finding that cannot be
fixed yet goes in `accepted` in [checks/govulncheck.nix](checks/govulncheck.nix)
with the reason; the check says when an entry is no longer needed.

## Module map

Each file is a function of the things it needs, by name. `default.nix` puts
them in one scope and `callPackage` supplies them from that scope or nixpkgs.

| Path | Holds |
|---|---|
| [default.nix](default.nix) | the scope, and the flake's per-system outputs |
| [settings.nix](settings.nix) | the Go release, vendor hashes, build variants, lint tiers, gosec exclusions, performance guards, cross-build targets |
| [package.nix](package.nix), [oci.nix](oci.nix) | the binary and its OCI image, one per variant |
| [lib/](lib) | `go` (the toolchain and the floor), `goSource`, `goModules` (vendored trees), `mkGoCheck`, `vulndb` |
| [formatter.nix](formatter.nix) | treefmt for `nix fmt` and `checks.fmt` |
| [checks/](checks) | static checks. [tools.nix](checks/tools.nix) holds each tool's command once, for the checks and the quality report alike |
| [tests/](tests) | unit, race, fuzz, bench, bench-stat, pgo, coverage, test binaries |
| [load/](load) | the app and the checks of the load harness, `bench/load` |
| [microvms/](microvms) | guests, topology and the VM runner |
| [quality-report/](quality-report) | the aggregated report |
| [devshell.nix](devshell.nix) | the dev shell |

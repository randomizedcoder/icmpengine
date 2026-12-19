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
| Get a coverage report | `nix build .#coverage && xdg-open result/coverage.html` |
| Get one report from every tool | `nix build .#quality-report && cat result/quality-report.md` |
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
| `go-sec`, `go-sec-cmd` | gosec, exclusions in `settings.gosecExcludes` |
| `govulncheck` | reachable vulnerabilities, both modules, against the `vulndb` flake input |
| `go-mod-hygiene` | the library's dependency graph has none of the CLI-only modules (prometheus, pkg/profile, go-cmd) |
| `cross-build` | both modules build for linux, darwin, windows and freebsd with `CGO_ENABLED=0` |
| `go-floor` | `go vet` and the tests pass under the Go release named in `go.mod` (1.27.5) |
| `cli-smoke` | the binary starts and reports its build information |
| `test-go-unit`, `test-go-race` | `go test ./...`, plain and under the race detector |
| `test-fuzz` | every `Fuzz*` target for 10s |
| `vm-*` | the microVM tests below |

Tier 2 lint (`nix build .#golangci-lint-comprehensive`, and `-cmd` for the CLI
module) and coverage are reports, not gates.

The Nix sandbox has no ping sockets, so the socket tests skip themselves in
the sandboxed test checks. They run for real in the VMs, where any skip is a
failure.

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
| Go dependencies | after changing a `go.mod`, set `vendorHash` (library) or `cmdVendorHash` (CLI) in [settings.nix](settings.nix) to `""`, run `nix build`, and paste the hash from the error |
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
| [settings.nix](settings.nix) | the Go release, vendor hashes, build variants, lint tiers, gosec exclusions, cross-build targets |
| [package.nix](package.nix), [oci.nix](oci.nix) | the binary and its OCI image, one per variant |
| [lib/](lib) | `go` (the toolchain and the floor), `goSource`, `goModules` (vendored trees), `mkGoCheck`, `vulndb` |
| [formatter.nix](formatter.nix) | treefmt for `nix fmt` and `checks.fmt` |
| [checks/](checks) | static checks. [tools.nix](checks/tools.nix) holds each tool's command once, for the checks and the quality report alike |
| [tests/](tests) | unit, race, fuzz, bench, coverage, test binaries |
| [microvms/](microvms) | guests, topology and the VM runner |
| [quality-report/](quality-report) | the aggregated report |
| [devshell.nix](devshell.nix) | the dev shell |

# ICMPEngine

ICMPEngine is a small, embeddable library for sending non-privileged ICMP echo
requests and receiving replies concurrently, without blocking on per-packet
timeouts.

Key features:
- One IPv4 socket and one IPv6 socket shared by every target; replies are matched to requests across many destinations concurrently.
- Concurrency is across `Ping` calls: each `Ping` is sequential (send, wait for the reply or its timeout, sleep the interval, send the next), while many `Ping`s run at once (see `PingAll`), to different hosts or to the same one. Outstanding packets from all of them are tracked centrally.
- Sequence numbers are reserved engine-wide per `Ping`, so a late reply to an earlier, timed-out `Ping` is never counted as a reply to a later one.
- A reply is accepted only if it matches its echo request: type, length, payload, and a random 64-bit nonce in the payload (see [Reply verification](#reply-verification)).
- `Result` reports min/mean/max/stddev and the RTT of every received reply (lost packets are counted in `Failures`, not as zero RTTs).
- A single expiry timer tracks the soonest-expiring outstanding ping using [container/heap](https://pkg.go.dev/container/heap) (a typed priority queue). Timeouts are per-ping, so one engine can mix a 10ms LAN host and an hours-away link (see `PingTimeout`).
- Built to embed: `context.Context` cancellation, functional-options construction, errors returned instead of `log.Fatal`, and standard-library [log/slog](https://pkg.go.dev/log/slog) logging (pass `nil` for none — no logging dependency).
- Leverages [golang.org/x/net/icmp](https://pkg.go.dev/golang.org/x/net/icmp) and IPPROTO_ICMP NonPrivilegedPing sockets ([lwn.net/Articles/422330](https://lwn.net/Articles/422330/)).
- Uses the standard library [net/netip](https://pkg.go.dev/net/netip) IP type.
- Configurable ICMP payload size and DSCP marking, for both IPv4 and IPv6 (see [Packet size and DSCP](#packet-size-and-dscp)).

```
go get github.com/randomizedcoder/icmpengine
```

Non-privileged ICMP on Linux requires the ping group range to include your gid:

```
sudo sysctl -w net.ipv4.ping_group_range="0 2147483647"
```

IPv4 and IPv6 are each best-effort: if one family's socket cannot be opened
(for example IPv6 disabled in a container) `Start` logs a warning and carries
on with the other, and `Ping` to the missing family returns
`ErrFamilyUnavailable`. Use `WithIPv4(false)` / `WithIPv6(false)` to skip a
family entirely. Read errors such as ICMP unreachable notifications no longer
stop the engine, and a packet the kernel refuses to send (`EMSGSIZE`,
`EHOSTUNREACH`, ...) counts as a failure for that packet only.

## Quickstart

Ping a single host (see [./example/simple](./example/simple/main.go)):

```go
package main

import (
	"context"
	"fmt"
	"net/netip"
	"time"

	"github.com/randomizedcoder/icmpengine"
)

func main() {
	eng, err := icmpengine.New(
		icmpengine.WithTimeout(500 * time.Millisecond),
	)
	if err != nil {
		panic(err)
	}

	ctx := context.Background()
	if err := eng.Start(ctx); err != nil {
		panic(err)
	}
	defer eng.Close()

	res, err := eng.Ping(ctx, netip.MustParseAddr("8.8.8.8"), 10, 100*time.Millisecond, icmpengine.SortRTTs())
	if err != nil {
		panic(err)
	}
	fmt.Printf("%s: success=%d/%d min=%s mean=%s max=%s\n",
		res.IP, res.Successes, res.Count, res.Min, res.Mean, res.Max)
}
```

Ping many hosts concurrently with a bounded worker pool
(see [./example/concurrent](./example/concurrent/main.go)):

```go
targets := []icmpengine.Target{
	{Addr: netip.MustParseAddr("8.8.8.8"), Count: 20, Interval: 50 * time.Millisecond},
	{Addr: netip.MustParseAddr("1.1.1.1"), Count: 20, Interval: 50 * time.Millisecond},
}
results, err := eng.PingAll(ctx, 4 /* workers */, targets) // results aligned to targets
```

Runnable examples and a fuller CLI:

```
go run ./example/simple     -dest 8.8.8.8 -count 5
go run ./example/concurrent -dest 8.8.8.8,1.1.1.1 -workers 4
(cd cmd/icmpengine && go run . -dest 127.0.0.1,::1 -count 10)  # separate module
```

### Logging

The engine logs via `log/slog`. Pass `icmpengine.WithLogger(l)` to supply a
`*slog.Logger`, or omit it (or pass `nil`) to disable logging entirely — there is
no logging dependency to pull in.

### Per-ping timeouts

`WithTimeout` sets the engine's default, but each `Ping` (and each `PingAll`
`Target`) can override it with `PingTimeout`, so different destinations can wait
different amounts of time — a 10ms LAN host and an hours-away interplanetary link
in the same engine:

```go
res, _ := eng.Ping(ctx, lan,  5, time.Second, icmpengine.PingTimeout(10*time.Millisecond))
res, _ := eng.Ping(ctx, mars, 5, time.Minute, icmpengine.PingTimeout(3*time.Hour))
```

The timeout machinery is covered by deterministic `testing/synctest` tests that
exercise the full range (LAN microseconds → Mars-rover hours) in fake time, so a
3-hour timeout test runs in microseconds.

### Packet size, DSCP, TTL, source address and Don't-Fragment

**Payload size** is a per-ping option. `PayloadSize(n)` appends `n` data bytes
after the 8-byte ICMP header — the same semantics as `ping -s n` (so
`PayloadSize(56)` yields a 64-byte ICMP message; the kernel adds the IP header).
It defaults to 0 (a bare echo request) and accepts `0..65500`. It works
identically for IPv4 and IPv6:

```go
res, _ := eng.Ping(ctx, addr, 5, time.Second, icmpengine.PayloadSize(56))
```

#### Reply verification

A datagram from the pinged address with an outstanding sequence number is only
taken as the reply if it also is an echo reply with code 0, has the length of
the request, and returns its payload. Anything else is ignored, counted in
`Engine.RejectedReplies()`, and leaves the request waiting for the real reply
or its timeout.

With a payload of 8 bytes or more, the first 8 bytes are a random nonce, new
for every packet; the rest is the `0x00..0xff` pattern `ping` uses. Someone who
cannot see the request cannot answer it, so a forged reply cannot make a dead
host look alive. **Use `PayloadSize(8)` or more where that matters.** With a
smaller payload (the default is 0) there is no room for the nonce, and a forged
reply needs only the address, the sequence number (which starts at a random
value) and, on Linux, the socket's ICMP identifier.

Notes:

- Replies are read up to 200 bytes, so a longer payload is compared that far.
- A host that changes or shortens the echo payload now counts as not answering.
- An ICMP error (unreachable, time exceeded, ...) that quotes the request's
  nonce must quote the right one. Routers may quote only the header; such an
  error is accepted on address and sequence number, so a forged error can fail
  a probe early but never pass one.

**DSCP** is an engine-level option. `WithDSCP(v)` marks every echo request with
the 6-bit DiffServ code point `v` (`0..63`), written into the IPv4 ToS / IPv6
Traffic Class byte as `v<<2` (the low two ECN bits stay zero). It is applied
once, at `Start`, to both the IPv4 and IPv6 socket. It is engine-wide rather
than per-ping because the engine shares one socket per family across all
concurrent pings, and IPv4 only exposes ToS as a persistent socket option:

```go
eng, _ := icmpengine.New(icmpengine.WithDSCP(46)) // 46 = EF (Expedited Forwarding)
```

**TTL / hop limit** is also engine-level. `WithTTL(n)` sets the outgoing IPv4
TTL (and the equivalent IPv6 hop limit) for every echo request, applied once at
`Start` to both sockets via `SetTTL` / `SetHopLimit`. It defaults to **64** (the
Linux `ping` / kernel default); a value of 0 keeps the kernel default without
setting the option, and the accepted range is `0..255`:

```go
eng, _ := icmpengine.New(icmpengine.WithTTL(1)) // e.g. TTL 1 to only reach the first hop
```

**Source address** is engine-level. `WithSource(addr)` binds the sockets so echo
requests leave from a specific local address (useful on multi-homed hosts). The
address applies to its own family only (an IPv4 source binds the IPv4 socket and
leaves IPv6 on the wildcard, and vice versa); binding a non-local address makes
`Start` fail:

```go
eng, _ := icmpengine.New(icmpengine.WithSource(netip.MustParseAddr("10.0.0.5")))
```

**Don't-Fragment** is engine-level and Linux-only. `WithDontFragment(true)` sets
the IPv4 DF bit (and the IPv6 equivalent) with a socket option
(`IP_MTU_DISCOVER = IP_PMTUDISC_PROBE`) — the same trick `ping -M probe` uses,
so **no raw socket / `CAP_NET_RAW` is required**. Combined with `PayloadSize` it
probes the path MTU. The kernel's cached path MTU is ignored, so a probe is
judged by the path as it is now, not by a "packet too big" reply from up to ten
minutes ago. On non-Linux platforms `Start` returns
`ErrDontFragmentUnsupported`:

```go
eng, _ := icmpengine.New(icmpengine.WithDontFragment(true))
res, _ := eng.Ping(ctx, addr, 1, 0, icmpengine.PayloadSize(1472)) // fails if the path MTU is smaller
fmt.Println(res.PathMTU) // e.g. 1400, reported by the router (or the interface MTU if the probe exceeds that)
```

### ICMP errors and reply hop limits

On Linux the engine enables `IP_RECVERR` / `IPV6_RECVERR`, so a packet that
draws an ICMP error fails immediately instead of waiting for its timeout, and
the error is reported in `Result.ICMPErrors` (`Unreachable`, `TimeExceeded`,
`PacketTooBig`, `ParameterProblem`, or `LocalError` when the kernel refused to
send it), with the reporting router's address and any MTU. `Result.PathMTU` is
the smallest MTU reported. `Result.HopLimits` holds each reply's TTL / hop
limit alongside `RTTs`. Other platforms do not report these: such packets time
out and `HopLimits` entries are `-1`.

```go
res, _ := eng.Ping(ctx, addr, 3, time.Second)
for _, e := range res.ICMPErrors {
	fmt.Println(e) // icmpengine: seq 1: time-exceeded from 192.0.2.254: no route to host
}
```

The CLI exposes these as `-size` (bytes), `-dscp` (0–63), `-ttl` (1–255),
`-source` (bind address) and `-df` (Don't-Fragment):

```
icmpengine -dest 8.8.8.8,2001:4860:4860::8888 -count 5 -size 56 -dscp 46 -ttl 64 -df
```

### Expiry backend

Outstanding pings are tracked in a swappable "expiry tracker" (a priority queue
with arbitrary removal). Because each `Ping` has at most one packet in flight,
the tracker holds at most one entry per concurrently pinged target, so the
backend choice only matters at thousands of concurrent targets; the default is
fine otherwise. Six backends are built in and selectable at construction,
all validated by the same correctness suite:

- `icmpengine.BackendDaryHeap` — 8-ary array heap (**default**; fastest on the realistic workload, O(1) peek, no external dependency).
- `icmpengine.BackendHeap` — `container/heap` binary min-heap (stdlib, O(1) peek, no external dependency).
- `icmpengine.BackendPairing` — pairing heap.
- `icmpengine.BackendBTree` — [`github.com/google/btree`](https://github.com/google/btree).
- `icmpengine.BackendRadix` — fixed-base radix trie.
- `icmpengine.BackendTimingWheel` — hierarchical timing wheel + btree overflow.

```go
eng, _ := icmpengine.New(icmpengine.WithExpiryBackend(icmpengine.BackendHeap)) // opt into the stdlib heap
```

The CLI exposes this as `-backend heap|dary|pairing|btree|radix|wheel`. The
**8-ary heap is the default** — benchmarking across `uniform` and `mixed`
(heterogeneous per-ping timeouts µs…hours) workloads plus the engine-level fleet
shows it consistently fastest, at the same allocations as the binary heap (just a
shallower, more cache-friendly array). The flat array heaps beat the pointer/bucket
structures because at these sizes cache behavior and constant factors decide it,
not asymptotics.

See **[docs/backends.md](./docs/backends.md)** for a per-backend guide (what each
is, pros/cons, when to pick it) and **[docs/benchmarking.md](./docs/benchmarking.md)**
for the full methodology, result tables, and the fan-out sweep.

<img src="./icmpengine.png" alt="xtcp diagram" width="75%" height="75%"/>

## Nix

This repo ships a Nix flake: a thin `flake.nix` plus modular `nix/`. See
**[nix/README.md](./nix/README.md)** for every target, check and VM test.

```
nix develop                     # dev shell
nix build .#icmpengine          # main binary (also -debug, -stripped)
nix run   .#default -- --dest 127.0.0.1,::1 --count 5
nix flake check -L              # lint, vet, gosec, govulncheck, tests, microVM tests
nix run   .#test-vm-topology-vm # ICMP errors through a namespace router, in a VM
```

The Nix sandbox has no ping sockets, so the socket tests (and the real ICMP
error tests) run inside microVM guests (`checks.x86_64-linux.vm-*`, need
`/dev/kvm`).

OCI image (scratch-based, single binary):

```
nix build .#oci-icmpengine && ./result | docker load
docker run --rm icmpengine:latest --version
# runtime ping needs NET_RAW or a permissive ping_group_range:
docker run --rm --sysctl net.ipv4.ping_group_range="0 2147483647" \
  icmpengine:latest --dest 127.0.0.1 --count 3
```

Consumers can pull the binary via the overlay
(`inputs.icmpengine.overlays.default` → `pkgs.icmpengine`).

## Dependency licenses

Dependancy                                                     | License         | Link
---                                                            | ---             | ---
Golang                                                         | BSD             | https://golang.org/LICENSE
github.com/google/btree v1.1.3                                 | Apache 2.0      | https://github.com/google/btree/blob/master/LICENSE
golang.org/x/net v0.65.0                                       | BSD             | https://golang.org/LICENSE
golang.org/x/sys v0.51.0                                       | BSD             | https://golang.org/LICENSE

CLI only (`cmd/icmpengine`, a separate Go module):

Dependancy                                                     | License         | Link
---                                                            | ---             | ---
github.com/pkg/profile v1.7.0                                  | BSD             | https://github.com/pkg/profile/blob/master/LICENSE
github.com/prometheus/client_golang v1.23.2                    | Apache 2.0      | https://github.com/prometheus/client_golang/blob/master/LICENSE

The IP type is the standard library [net/netip](https://pkg.go.dev/net/netip),
and logging is the standard library [log/slog](https://pkg.go.dev/log/slog), so
neither `inet.af/netaddr` nor `hashicorp/go-hclog` is a dependency any more.

The **library** needs only `golang.org/x/net`, `golang.org/x/sys` and
`github.com/google/btree` (the latter tiny, with zero transitive dependencies),
and never executes external commands. The CLI lives in its own module
(`cmd/icmpengine/go.mod`), so its profiling and Prometheus dependencies never
appear in the library's module graph. The `go 1.26.0` floor is the oldest
release the code builds with, so that a program on Go 1.26 can import the
library without raising its own `go` line. Build with the current stable
release for its security fixes.

```
$ cat go.mod
module github.com/randomizedcoder/icmpengine

go 1.26.0

require (
	github.com/google/btree v1.1.3
	golang.org/x/net v0.65.0
	golang.org/x/sys v0.51.0
)
```

How to tag
```
git tag
git tag -a v1.0.1 -m "v1.0.1"
git push origin --tags
```
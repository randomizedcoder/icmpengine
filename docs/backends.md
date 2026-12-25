# Expiry backends

icmpengine tracks every outstanding ping in a "expiry tracker" — a **priority
queue with arbitrary removal** — so the expirer can find the soonest ping to time
out and the receiver can remove one the instant its reply arrives. That structure
is pluggable: six backends ship, all selectable at construction and all validated
by the same correctness suite (peek order, interior/duplicate removal, deleteAddr,
plus an 8000-op differential fuzz test against a reference heap).

This page is the **decision guide** — what each backend is, its pros and cons, and
when to pick it. For the full measurement methodology and workloads see
[benchmarking.md](./benchmarking.md).

## Selecting a backend

```go
eng, _ := icmpengine.New(icmpengine.WithExpiryBackend(icmpengine.BackendDaryHeap))
```

CLI: `-backend heap|dary|pairing|btree|radix|wheel`.

The operations the backend must serve (all under one mutex, so implementations
need not be concurrency-safe): `push` (a packet is sent), `remove(addr,seq)` (a
reply arrived *or* a timeout fired — the common case), `peek()` (the expirer reads
the soonest, very frequent), and `deleteAddr` (a Ping finished). `N` is the number
of pings outstanding at once.

## The backends

### `BackendDaryHeap` — 8-ary array heap *(default, fastest)*

An array min-heap with fan-out 8 instead of 2. A shallower tree means sift-down
touches fewer, more cache-local nodes. Fan-out 8 was chosen from a 2/4/8/16 sweep.

- **Pros:** **fastest across the realistic (mixed) and engine-level benchmarks**,
  at the *same* 3 allocs/op as the binary heap; O(1) peek, zero dependencies. This
  is the **default**.
- **Cons:** scans up to 8 children per sift step (cheap); slightly more code than
  the stdlib heap (but covered by the shared correctness + differential-fuzz suite).
- **Use when:** you want the best measured performance with no downside — i.e. leave
  it as the default.

### `BackendHeap` — binary `container/heap`

A binary min-heap keyed by expiry plus an `addr→seq→*pending` index for O(1)
lookup / O(log n) removal. Peek is O(1).

- **Pros:** the standard library implementation — simplest and most familiar; zero
  dependencies, O(1) peek, cache-friendly contiguous array, 3 allocs/op.
- **Cons:** slightly deeper than the 8-ary heap, so a touch slower on the
  remove-heavy churn.
- **Use when:** you prefer the stdlib structure, or as the baseline everything else
  is measured against. A one-line opt-in.

### `BackendPairing` — pairing heap

A multiway tree with O(1) push/peek and amortized-log removal; arbitrary removal
cuts a node via child/sibling/prev back-pointers and re-melds.

- **Pros:** O(1) push, competitive overall, **best on the uniform (monotonic)
  workload**.
- **Cons:** pointer-based (one extra allocation per entry for its node), so slightly
  behind the array heaps on the mixed workload and a bit more cache-hostile.
- **Use when:** insert-dominated, largely-monotonic timeout patterns.

### `BackendBTree` — `github.com/google/btree`

A generic B-tree ordered by `(expiry, addr, seq)` with the same index for removal;
all operations O(log n).

- **Pros:** battle-tested library; supports ordered iteration/range scans (which
  this workload does not use).
- **Cons:** pointer-chased nodes lose to a contiguous array for a pure priority
  queue; slower and its lead over the heaps *worsens* with N.
- **Use when:** you separately need ordered traversal, or you already depend on it.

### `BackendRadix` — fixed-base radix trie

An MSD digit trie over the 64-bit `expiry.UnixNano()` key (8-bit digits → 8 levels),
full-width leaves so peek is exact; an occupancy bitmap per node finds the min
child in O(1). All ops are O(8) — **constant in N**.

- **Pros:** genuinely O(constant); no monotonicity assumption (unlike a classic
  Dijkstra radix heap, which is *incorrect* here — arbitrary removal and
  non-monotone inserts violate its invariant).
- **Cons:** the constant is large — 8 map-backed levels and ~9–13 allocs/op make it
  the **slowest** in practice. Asymptotics lose to locality at these sizes.
- **Use when:** essentially a study in "O(constant) ≠ fast." Not recommended for
  production here.

### `BackendTimingWheel` — hierarchical timing wheel

Four absolute-time bucket levels (µs/ms/s/1000s) with per-slot sorted lists and an
occupancy bitmap, plus a `google/btree` overflow for out-of-range keys.

> **Do not use this backend under load.** It gets slower as the engine ages. With
> about 12,500 requests outstanding, an insert and a removal take 2 µs on a new
> wheel and 79 µs on one that is 5 seconds old. The default heap takes 2.3 µs
> either way.

- **Why:** a timing wheel is fast only while it turns. The ones in the Linux
  kernel, Netty and Kafka move with the clock. This one has no clock: its base is
  the first key it ever saw, and stays there. A second after that, every new entry
  falls in the level of 1-second slots; after 17 minutes, in that of 1000-second
  slots. One slot then holds most of the outstanding requests, and each insert
  walks its sorted list.
- **Cons:** the above; and timeouts that differ widely push much of the working set
  into the btree overflow.
- **Use when:** never in production. It is kept for comparison. The numbers under
  load are in [the latency and jitter experiment](./experiments/latency-jitter.md).

## Results at a glance

Mixed workload (heterogeneous per-ping timeouts µs…hours; the realistic case),
ns/op on the dev machine — lower is better:

| backend | N=1000 | N=100000 | allocs/op | notes |
|---|--:|--:|--:|---|
| **dary8 (default)** | **504** | **680** | 3 | fastest |
| heap | 540 | 732 | 3 | stdlib binary heap |
| pairing | 587 | 768 | 4 | best on uniform |
| btree | 943 | 1906 | 3 | ordered iteration you don't need |
| wheel | 871 | 1997 | 4 | measured new; far slower as it ages (above) |
| radix | 1867 | 2179 | ~9–13 | O(const), large const |

Engine-level (`BenchmarkEngineFleet`, 1000 targets under packet loss) confirms the
same ordering: dary8 < pairing < heap < btree < wheel < radix.

## Recommendation

- **`BackendDaryHeap` is the default** — fastest across every workload with no
  downside (same allocations as the binary heap), and validated by the full
  correctness + differential-fuzz + race suite.
- **`BackendHeap`** (stdlib binary heap) is a one-line opt-in if you prefer it.
- **`BackendTimingWheel` must not be used under load** (see above).
- The pointer/bucket structures (btree, wheel, radix) are correct and available,
  but at the fleet sizes icmpengine runs, **cache behavior and constant factors
  decide it, not asymptotics** — which is why the flat array heaps win.

## Adding a backend: switch vs dispatch table

Selecting a backend goes through small `switch` statements (`newExpiryTracker`,
`Backend.String`, the CLI's `parseBackend`). These are cold paths — run once per
engine / at startup — and the per-packet hot path already dispatches through the
`expiryTracker` interface, so the switches never touch the fast path.

If you wonder whether growing that list should turn the switches into map/slice
dispatch tables, `dispatch_bench_test.go` measures it: a dense-integer switch (like
`Backend`) compiles to a jump table — O(1), as fast as a slice and faster than a
map, and it does not degrade as cases grow; a string switch beats a `map[string]`
until there are many more cases. So keep the switches; only reconsider a **string**
switch once it reaches dozens of cases.


See [benchmarking.md](./benchmarking.md) for the workloads, the fan-out sweep, the
full per-size tables, and how to reproduce.

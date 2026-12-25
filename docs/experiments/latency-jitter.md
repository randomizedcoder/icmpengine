# Latency and jitter

## Question

What does the engine cost, and which expiry backend is best, when tens of
thousands of requests are in flight and the replies come back out of order?

The harness already pings hp2 and hp3 from hp1 over the 25 GbE links, and can
delay the replies with netem. But the experiments so far barely load the tracker
of outstanding requests:

- **It is shallow.** Without a delay, a reply is back within milliseconds. In F1,
  the one row with a delay that the experiments used, about 300 replies are
  delayed at a time (6,250 a second × 50 ms).
- **It is filled in order.** Every request has the same timeout, so each new one
  expires last and goes in at the end of the tree. Jitter does not change that.
  It only changes the order in which entries are *removed*.

So delay, jitter and timeouts are three separate knobs:

| knob | what it does to the tracker |
|---|---|
| delay × rate | depth: 100k/s × 200 ms = 20,000 entries |
| jitter | removals from anywhere in the tree, not near the front |
| mixed timeouts | insertions anywhere in the tree, not at the end |

The default backend is the 8-ary heap, not the btree. The test runs all six
backends, so it also shows whether that default holds.

## Change

None to the engine. What changes is the load on its tracker, the expiry backend
(`BACKEND`), and whether the tracker is in shards.

### Test bed

- hp1 runs the engine. hp2 and hp3 answer, each over its own 25 GbE link, and
  each takes half of the targets in every row. That halves the load on each
  netem queue.
- netem sits on the responders' egress, and only echo replies go through it. The
  engine sees the same RTT as if both directions were delayed. PTP, which sets
  the responders' clocks over the same links, must not be delayed: netem times
  its delays by those clocks ([why](../engine-load.md#valid-runs)). A run in
  which a clock is more than 500 ppm off is invalid (`clock_ppm_max`).
- Jitter is one standard deviation of a normal distribution.

#### No tail drops

Every netem gets `limit 100000`, already the harness's default
(`NETEM_LIMIT`). The default netem limit of 1,000 would drop most replies here.

A target has one request out at a time, so in the rows where the timeout is
longer than the RTT, a queue never holds more than its host's targets: 30,000
in the largest row. In H4 replies outlive their timeout, but at 50k/s per host
and at most about 360 ms, about 18,000 are queued.

The run checks this instead of trusting it:

- `bbcmp collect` samples `tc -s -j qdisc` once a second on both responders. A
  run in which a queue reaches 90 % of its limit is invalid. The CSV has the
  peak (`netem_qlen_max`) and the drops (`netem_drops`).
- In rows without configured loss, any netem drop makes the run invalid. netem
  counts its random loss and its tail drops in the same counter, so in rows with
  loss only the length of the queue can tell.

### Rows

Group H in `matrix.go`. 50,000 targets, open loop at 100k/s (each target
every 500 ms), which is below the engine's ceiling, so CPU per packet can be
compared. H6 is a closed loop, to find the ceiling.

| row | delay ± jitter | timeout | in flight | what it isolates |
|---|---|---|---|---|
| H0 | none | 1 s | few | control |
| H1-50 | 50 ms | 1 s | 5,000 | depth |
| H1-200 | 200 ms | 1 s | 20,000 | depth |
| H2-20 | 200 ± 20 ms | 1 s | 20,000 | removal out of order |
| H2-40 | 200 ± 40 ms | 1 s | 20,000 | the same, wider |
| H3 | 200 ± 40 ms | 0.5, 1, 2, 5 or 10 s, random per Ping | 20,000 | insertion out of order too: the hardest case for the btree |
| H4 | 200 ± 40 ms | 200 ms | up to 20,000 | about half the replies are late: reply and expirer race |
| H5 | internet mix: 20–200 ms ± 15 %, 2 % loss | 0.5, 1 or 2 s, random per Ping | about 10,000 | a realistic fleet |
| H6 | 200 ± 40 ms, closed loop, 60,000 targets | as H3 | up to 60,000 | the ceiling with a deep tree |

Jitter stops at 40 ms so that the check for impossible RTTs keeps a floor (four
standard deviations below the delay). With 50 ms the floor would be 0.

With 4 shards each tree holds a quarter of the entries. That is part of what is
measured: the `s1-` variants have the whole depth in one tree.

### Variants

| variants | build, sockets | backends | rows | runs |
|---|---|---|---|---|
| backends | shards, 4 | all six | H0, H1-200, H2-40, H3, H6 | 90 |
| detail | shards, 4 | dary, btree | H1-50, H2-20, H4, H5 | 24 |
| one tree | shards, 1 | dary, btree | H3, H6 | 12 |
| before shards | cheap, 4 | dary, btree | H3, H6 | 12 |
| profiles | shards, 4 | dary, btree | H3 | 2 |

Three runs each, one for profiles: 140 runs.

The builds are the ones of [tracker-shards](tracker-shards.md):
`cheap` is `f8f67d8`, `shards` is `a8dc8f9`.

## Run it

140 runs, about 3 hours. First the [pilot](latency-jitter-pilot.md): its four
conditions must hold. Prepare the hosts as in the
[runbook](../../bench/load/README.md), then, from the top of the repository:

```sh
nix run .#load -- experiment latency-jitter --dry-run   # what it will do
nix run .#load -- experiment latency-jitter
```

It makes the `cheap` and `shards` builds itself. The variants are in
[`latency-jitter.conf`](../../bench/load/experiments/latency-jitter.conf).

The tracker's share alone, without a network, is `BenchmarkTracker/jitter`:

```sh
nix run .#load -- microbench . . 'Tracker/jitter'
```

## Expect

Written before the run.

- **Depth:** CPU per packet rises from H0 to H1-200, by less than 10 % with
  `dary`.
- **Order:** `btree` loses more than `dary` between H1-200 and H3.
- **Backends:** the microbenchmark `SendRegister` ranges from about 250 ns
  (`dary`) to 880 ns (`radix`), with `btree` at 320 ns. A packet costs the engine
  many microseconds, so `dary` against `btree` may well be too small to see.
  That would be a result: the choice hardly matters to a user.
- **Shards:** with 4 sockets, `shards` beats `cheap` in H6.
- **Correct everywhere:** no impossible RTTs, but for a few in H1 and H6 that are
  at most some 15 ms short ([seen in the pilot](latency-jitter-pilot.md#results)); at least 99.9 % success in H0 to
  H3; 50 % ± 5 in H4.

What it decides: whether `dary` stays the default, and whether the shards hold
up with deep trees. If another backend uses at least 5 % less CPU per packet in
H3 and is no worse elsewhere, it becomes the candidate for the default.

## Results

2026-12-24, `results/2026-12-24-latency-jitter`, engines `f8f67d8` and `a8dc8f9`,
kernel 7.2.6, go1.27.5, 8 CPUs. 140 runs, all valid. One (`s4-btree`, H0, run 3)
was repeated: the responders had answered 31 fewer requests than they received.
Medians of 3 runs, which were within about 1 % of each other, mostly. The fullest
netem queue held 29,994 of its 100,000 packets; netem dropped only the loss that
H5 asks for, and no clock was more than 26 ppm off.

µs of CPU per packet with 4 sockets and shards. The offered rate is 100k a second,
and every backend but `wheel` sent it:

| backend | H0 | H1-200 | H2-40 | H3 | H3 against `dary` | H6 ceiling, sent/s |
|---|---|---|---|---|---|---|
| `dary` | 22.7 | 26.9 | 29.2 | 29.1 | | 288,186 |
| `heap` | 23.1 | 26.9 | 29.6 | 29.4 | +1 % | 286,890 |
| `pairing` | 23.4 | 25.8 | 29.6 | 29.8 | +2 % | 287,522 |
| `btree` | 23.6 | 26.6 | 31.0 | 31.3 | +7 % | 262,541 |
| `radix` | 26.8 | 29.3 | 32.9 | 33.5 | +15 % | 237,223 |
| `wheel` | 196.8 | 204.6 | 209.8 | 143.4 | ×4.9 | 31,512 |

`wheel` reached only 22k to 34k a second at any load, and lost 4 to 7 % of the
replies.

| row | `dary` µs CPU/packet | `btree` | success % |
|---|---|---|---|
| H1-50 | 26.4 | 27.1 | 100 |
| H2-20 | 28.9 | 30.3 | 100 |
| H4 | 30.6 | 31.2 | 49.9 |
| H5 | 31.4 | 33.7 | 98.0 |

One lock against shards, and one socket:

| variant | H3 sent/s | µs CPU/packet | success % | H6 sent/s | success % |
|---|---|---|---|---|---|
| `dary`, 4 sockets, shards | 99,953 | 29.1 | 100 | 288,186 | 100 |
| `dary`, 4 sockets, one lock | 100,014 | 29.6 | 100 | 144,017 | 99.6 |
| `dary`, 1 socket | 97,753 | 28.2 | 99.65 | 139,443 | 95.7 |
| `btree`, 4 sockets, shards | 99,965 | 31.3 | 100 | 262,541 | 100 |
| `btree`, 4 sockets, one lock | 100,054 | 31.3 | 99.91 | 101,506 | 99.0 |
| `btree`, 1 socket | 93,300 | 30.8 | 98.86 | 100,402 | 94.5 |

What one socket loses is dropped at its full receive queue on hp1 (`sock_drops`:
14,000 to 23,000 a run in H3 and about 373,000 in H6 with `dary`).

In the CPU profiles of H3, adding, finding and removing an entry is 7 % of the
CPU with `dary` and 14 % with `btree`. The write is 19 and 18 %.

## Conclusion

- **`dary` stays the default.** No backend uses 5 % less CPU in H3, and none has a
  higher ceiling. `heap` and `pairing` are within 4 % of it in every row.
- **Order matters more than expected, for `btree`:** from H1-200 to H3, `dary` rises
  by 8 % and `btree` by 17 %. Expected was a difference too small to see; it is 7 %
  in H3 and 9 % of the ceiling.
- **Delay costs 18 %, not under 10 %,** from H0 to H1-200 with `dary`. Depth is
  hardly the reason: H1-50, with a quarter of the entries, costs 16 %. It may be that
  spread-out replies are read in smaller batches; that was not measured.
- **The shards double the ceiling** with deep trees (×2.0 with `dary`, ×2.6 with
  `btree`), and cost nothing at 100k a second. They stay.
- **One socket is not enough with delayed replies:** it loses replies already at
  100k a second. Its receivers and its lock fall behind, so it also gains nothing
  from a better tracker. This is the case for
  [adaptive sockets](auto-sockets.md).
- **`wheel` is unfit for load.** Its documentation now says so.
- **Matching is correct**, with one point open: no rejected replies, H4 at 49.9 %,
  and impossible RTTs only as expected, in H1 (73 to 178 of 6 million) and H6 (5 at
  most). But a few were further below the floor than the 15 ms of the pilot: up to
  33 ms with `dary`, and 44 ms with `wheel`.

## Left out: every host pings the others

hp2 and hp3 have a 25 GbE link of their own, which no test uses. A full mesh,
where each host runs an engine and answers the other two, is a good soak test for
correctness. It is left out of the comparison above for two reasons:

- Each host would then share its CPUs between the engine and the replies, so a
  change in the rate could come from either.
- hp2 and hp3 isolate CPUs 2–7 for the responder. An engine there would get two
  CPUs unless it is pinned to more.

If wanted, it becomes a row M1: three engines, netem on all six ports, one hour,
checked for impossible RTTs, a flat heap and no netem drops.

# icmpengine under load on 25 GbE

A plan for finding the limits of icmpengine itself on the hp1–hp3 test bed,
and for testing changes that move them. **Status: harness built and smoke
tested (2026-12-23); no measured pass yet.** The engine is at `origin/main`
`84c8cfa` (concurrent Pings to one address, reply nonces).

## Why

The [blackbox comparison](./blackbox-comparison.md) measured icmpengine
inside blackbox_exporter. There, `Engine.Ping` was 3.3 % of the exporter's
CPU (T6): HTTP, gzip, the result history and garbage collection took the
rest, so those runs never came near the engine's own limits. This plan runs
the engine in its own process, `ieload`, with nothing else on the hot path.

Questions:

- How many echo requests a second can one engine send and match, and what
  stops it: the CPU, the one socket per family, the one lock, or the kernel?
- What does one packet cost in CPU, and how does that change with the number
  of targets, the payload and the RTT?
- Does every reply still go to the right request when the engine is
  saturated, sequence numbers wrap many times a second, and replies come late,
  twice or out of order?
- Which change to the engine moves the limit, and by how much?

## Test bed

The hosts of the [blackbox comparison](./blackbox-comparison.md#testbed),
checked on 2026-12-23: kernel 7.2.6 (generations hp1 237, hp2 324, hp3 69),
`isolcpus=2-7`, ConnectX-4 Lx at MTU 9,700 on all three links, idle RTT
about 0.07 ms, 9,672-byte don't-fragment pings pass.

| host | role | link to hp1 |
|---|---|---|
| hp1 | runs `ieload`, the engine under test | — |
| hp2 | responder: `10.20/16`, `fd20:20::/64`; drops `10.21/16`, `fd21:21::/64` (dead); `10.22/16` for the unreachable rows | `10.10.12.1` – `.2`, hp2 `enp1s0f0np0` |
| hp3 | responder: `10.30/16`, `fd30:30::/64` | `10.10.13.1` – `.3`, hp3 `enp1s0f1np1` |

- The responders answer in the kernel, in the receive interrupt, which runs
  on their CPUs 2–7. They keep their CPU isolation.
- hp1 runs without isolation for the measured passes: `bench/load/kexec.sh`
  restarts it on the same kernel without `isolcpus` (see the
  [blackbox notes](./blackbox-comparison.md#cpus-for-the-exporter) for what
  can go wrong), and `teardown.sh --reboot` restores it.
- A row split over hp2 and hp3 uses both of hp1's 25 GbE ports.
- Moving to kernel 7.3.7 is waiting on the `urp` module of uds-rdma-proxy,
  which does not yet install the `urp.ko.cer` that nixpkgs now requires of
  out-of-tree modules. All results here are on 7.2.6.

### Responder capacity (Z0)

Before the first pass: send echo requests from hp1 with a packet generator
(`trafgen`, from `nix shell nixpkgs#netsniff-ng`), not the engine, and count
replies on hp2 and hp3. Each must answer at least three times the engine's
highest rate, or rows near that rate measure the responder. If one cannot,
an XDP echo reflector (the xdp2 tooling on the hosts) replaces the kernel's
answer. `bench/load/z0.sh` does this: trafgen sends 84-byte echo requests
to random addresses in each responder's /16 for 10 s per rate.

First run, 2026-12-23. All three hosts were on 7.2.6 with isolation, so each
responder had 2 CPUs for its tasks; interrupts are not isolated.

| responder | offered | sent/s | answered/s | NIC drops | busiest CPU softirq |
|---|---|---|---|---|---|
| hp2 | 200k | 200,003 | 199,994 | 0 | 12 % |
| hp2 | 400k | 400,003 | 399,995 | 0 | 22 % |
| hp2 | max | 1,009,175 | 1,009,141 | 0 | 55 % |
| hp3 | 200k | 200,004 | 200,000 | 0 | 11 % |
| hp3 | 400k | 400,003 | 400,000 | 0 | 23 % |
| hp3 | max | 1,002,984 | 1,002,980 | 0 | 55 % |

- trafgen tops out near 650k/s with `--rate` and about 1.0M/s without, so
  1.0M/s is the sender's limit, not the responder's.
- Each responder answered every request it got, at 2.5× the highest row
  (B1-400k, all on hp2). Softirq grows linearly with rate, so a CPU saturates
  near 1.8M/s. That is close to the 3× rule but not under it, so the kernel
  answers, with no XDP reflector. B1 rows check the responder's softirq
  (validity, below) in case it gets there first.

## Harness: `bench/load`

| part | what |
|---|---|
| `ieload run` | one engine, one goroutine per target, each calling `Ping` until the end of the measured time; `/metrics` and `/debug/pprof` on port 9116 |
| `ieload matrix` | the test matrix (`matrix.go` is the single source; also the mixes and the 2 s limit per Ping) |
| `ieload report` | run directories → CSV and a Markdown table of medians |
| `bbcmp collect` (from `bench/blackbox`) | once a second: process CPU, `/metrics`, ICMP and IP counters, ping socket drops and queue (`/proc/net/icmp`, `icmp6`), softirq time per CPU, NIC counters from `ethtool -S` |
| `build.sh`, `setup.sh`, `kexec.sh`, `run.sh`, `pass.sh`, `teardown.sh` | as in `bench/blackbox`; `teardown.sh` fails if a host is not left as it was found |

```sh
cd bench/load
./build.sh && ./setup.sh
./kexec.sh                                       # hp1 without CPU isolation
ROWS="A1-1 A1-10 A1-100 A1-1k A1-10k A1-65k" RUNS=2 ./pass.sh
ROWS="A1-1k" PROFILE=1 ./pass.sh                 # one profiled run per row
OVERRIDE="TARGETS=4000" ./run.sh A2-8cpu 1       # repeat a row at the knee A1 found
./bin/ieload report -dir results/<date> -csv results/<date>/results.csv -summary results/<date>/summary.md
./teardown.sh --reboot
```

### Load

- **Closed loop** (interval 0): each target sends its next echo request as
  soon as the last one resolved. The rate is what the engine and the path
  give. This finds the ceiling.
- **Open loop** (interval above 0): each target is pinged once per interval,
  starts spread over one interval, so the offered rate is targets ÷ interval
  as long as replies come back within the interval. This measures cost and
  latency at a fixed rate.
- Each target calls `Ping` with `count` echo requests, again and again. Rows
  keep one Ping under 2 s at its nominal RTT (checked by `Validate`).

### Counting

`Result` has no send times per packet, so:

- **Packets, replies, failures:** a Ping's packets are taken as spread
  evenly over its duration; the share inside the measured time is counted.
  Without this, a saturated engine (RTT 7 ms, 1,000-packet Pings of 7 s)
  quantised the rate to whole Pings: three smoke rows all read exactly
  2,000,000 packets in 15 s.
- **Events** (RTT histogram, impossible RTTs, ICMP errors, out of order):
  whole Pings whose midpoint is in the measured time.
- A Ping that ends in an error still counts the packets it reports. A Ping
  cancelled by the runner after the measured time is not an error.
- The kernel's `Icmp.OutEchos` and `InEchoReps` on hp1 are reported beside
  the runner's numbers as a check. In the smoke runs they agreed within
  1.2 % (0.1 % in A1-1k).

**Impossible RTT:** shorter than the delay `netem` adds, less four standard
deviations of its jitter and 0.5 ms. A reply matched to the wrong request
shows up this way.

### Valid runs

`ieload report` marks a run invalid, with the reason, when the test bed and
not the engine was the limit:

- a responder received more echo requests than it answered (over the whole
  run; more replies than requests is fine, `netem duplicate` makes them);
- a responder's NIC counted `rx_out_of_buffer` or `rx_discards_phy`;
- a responder CPU spent more than 80 % in softirq in the measured time;
- the engine host or a responder was not sampled.

Drops on hp1 itself (socket queue, NIC) are results, not faults of the test
bed: they are not an input to the check at all.

## What is measured

| where | what |
|---|---|
| ieload | sent and answered per second; live success; RTT p50, p90, p99, p99.9, max, overall and per band; impossible RTTs; `RejectedReplies` in the measured time; ICMP errors; out of order; per-second series |
| hp1 process | CPU per packet (user and system), CPU cores used, GC share of CPU, heap, goroutines, scheduler latency p99 |
| hp1 kernel | echo requests out and replies in per second; ping socket drops and largest receive queue; NIC counters |
| responders | echo requests in and replies out; NIC drops; softirq per CPU; `tc -s qdisc` after the run |
| profiled runs | Go CPU, mutex, block, allocation and heap profiles; a 2 s trace; `perf record -a` (20 s) and `-p` (10 s) |

## Test matrix

Base case: 1,000 targets on hp2, IPv4, closed loop, 100 echo requests per
Ping, 100 ms timeout, 56-byte payload (the engine's default, with a nonce),
2 receivers per family, `dary` backend, `GOMAXPROCS=8`, 10 s warm-up, 60 s
measured. Each row changes one thing; `ieload matrix -row ID` prints all of
its values. The expected column holds hypotheses.

A Ping must end within 2 s (`maxPingTime`): results are counted per Ping.
In a closed loop every target has one request out, so each waits behind
the others at the engine's ceiling, and `Validate` estimates a Ping's time
from a model of that ceiling: 50,000 requests a second per CPU, up to 3
CPUs, as the first pass measured. The A1 rows' count therefore falls with
the number of targets (`closedCount`: 100 up to 3,000 targets, 30 at 10k, 4
at 65k). The first pass used 1,000 for every row: A1-10k Pings took about
90 s, and A1-65k's never ended in the run.

| id | description | expected |
|---|---|---|
| A1-1 | concurrency sweep, closed loop, 1 targets | rate rises, then flattens when hp1 runs out of CPU; RTT p99 grows past that point |
| A1-10 | concurrency sweep, closed loop, 10 targets | rate rises, then flattens when hp1 runs out of CPU; RTT p99 grows past that point |
| A1-100 | concurrency sweep, closed loop, 100 targets | rate rises, then flattens when hp1 runs out of CPU; RTT p99 grows past that point |
| A1-1k | concurrency sweep, closed loop, 1k targets | rate rises, then flattens when hp1 runs out of CPU; RTT p99 grows past that point |
| A1-10k | concurrency sweep, closed loop, 10k targets | rate rises, then flattens when hp1 runs out of CPU; RTT p99 grows past that point |
| A1-65k | concurrency sweep, closed loop, 65k targets | rate rises, then flattens when hp1 runs out of CPU; RTT p99 grows past that point |
| A2-1cpu | CPU scaling: GOMAXPROCS 1 | less than linear: one socket and one lock per family |
| A2-2cpu | CPU scaling: GOMAXPROCS 2 | less than linear: one socket and one lock per family |
| A2-4cpu | CPU scaling: GOMAXPROCS 4 | less than linear: one socket and one lock per family |
| A2-8cpu | CPU scaling: GOMAXPROCS 8 | less than linear: one socket and one lock per family |
| A3-r1 | 1 receivers per family | no gain past 2: the receivers share one socket |
| A3-r2 | 2 receivers per family | no gain past 2: the receivers share one socket |
| A3-r4 | 4 receivers per family | no gain past 2: the receivers share one socket |
| A3-r8 | 8 receivers per family | no gain past 2: the receivers share one socket |
| A4-dary | expiry backend dary | within 5 % of each other |
| A4-heap | expiry backend heap | within 5 % of each other |
| A4-pairing | expiry backend pairing | within 5 % of each other |
| A4-btree | expiry backend btree | within 5 % of each other |
| A5-c1 | 1 echo requests per Ping, 100 targets | count 1 costs several times more per packet; allocations and GC are per Ping |
| A5-c10 | 10 echo requests per Ping, 100 targets | count 1 costs several times more per packet; allocations and GC are per Ping |
| A5-c1000 | 1000 echo requests per Ping, 100 targets | count 1 costs several times more per packet; allocations and GC are per Ping |
| B1-50k | open loop at 50k echo requests per second | CPU per packet flat until near the ceiling; RTT p99 within 50 us of A1-1 below half the CPU |
| B1-100k | open loop at 100k echo requests per second | CPU per packet flat until near the ceiling; RTT p99 within 50 us of A1-1 below half the CPU |
| B1-200k | open loop at 200k echo requests per second | CPU per packet flat until near the ceiling; RTT p99 within 50 us of A1-1 below half the CPU |
| B1-400k | open loop at 400k echo requests per second | CPU per packet flat until near the ceiling; RTT p99 within 50 us of A1-1 below half the CPU |
| C1-56 | payload 56 bytes | more bytes per packet, fewer packets |
| C1-1400 | payload 1400 bytes | more bytes per packet, fewer packets |
| C1-8972 | payload 8972 bytes | about 340k requests a second fill 25 Gb/s; replies verified though only 200 bytes are read; 0 rejected |
| D1 | targets split over hp2 and hp3 | as A1-1k if hp1 is the limit |
| D2 | IPv6 | within 10 % of the base case |
| D3 | dual stack: half IPv4, half IPv6 | more than A1-1k if the one socket per family is a limit |
| E1-1ms | 1 ms delay, 10k targets every 100 ms (100k a second) | about 100 in flight; rate and CPU per packet as with no delay |
| E1-20ms | 20 ms delay, 10k targets every 100 ms (100k a second) | about 2000 in flight; rate and CPU per packet as with no delay |
| E1-100ms | 100 ms delay, 10k targets every 100 ms (100k a second) | about 10000 in flight; rate and CPU per packet as with no delay |
| E2 | internet mix, 10k targets | 98 % success; RTT right in every band |
| E3 | 10 % dead targets | dead requests time out on time; live ones unaffected |
| F1 | late replies, sequence numbers wrapping: 5 ms timeout, 1 in 8 targets 50 ms away, 50k a second | band 0 all timeouts; bands 1 to 7 all replies; no RTT above 5 ms; 0 impossible RTTs |
| F1-sat | as F1, closed loop: past the ceiling, replies wait in the socket queue longer than the timeout | replies read after the timeout counted in LateReplies, not as successes; no RTT above 5 ms |
| F2 | as F1 with payload 0, so no nonce | as F1: late replies are not matched to newer requests |
| F3 | 1 % of replies duplicated | successes never above requests sent |
| F4 | 25 % of replies reordered | 100 % success; out-of-order counted |
| F5 | small socket receive buffer | socket drops on hp1 match the extra failures; no stall |
| F6 | ICMP unreachable for every request, no rate limit | every request fails at once with an Unreachable error |
| F7 | as F6 with the default ICMP rate limit | about 1 a second fails at once; the rest at the timeout |
| F8 | responder gone for 30 s | failures only in that window; memory back to its level before |
| F9 | Close at full load | Close returns within the read deadline; no goroutines left |
| G1 | soak: internet mix, 100k targets over hp2 and hp3, 200k a second, 1 hour | flat heap, goroutines and descriptors; 0 impossible RTTs |

5 runs per row for the rows that compare changes, 2 for the first pass:
45 rows × 2 × 75 s is about 2 hours, plus the 1-hour soak.

## Optimisation candidates

Each is one change, compared with the same rows over 5 runs with the
`bench-stat` tooling; kept if it gains at least 5 % and makes no other row
worse. None is assumed to help until a profile points at it.

| # | candidate | the signal that justifies it | rows |
|---|---|---|---|
| 1 | Do not reset the read deadline on every read; closing the socket already ends the receiver | runtime timer functions in the CPU profile | A1, B1 |
| 2 | `recvmmsg` (own `Syscall6` path, `WithReceiveBatch`, default 32), one `e.mu` hold per batch. Done: see below | `recvmsg` share in `perf`; few packets per wake-up | A1, A3, B1 |
| 3 | **Next** (the write-lock ceiling, see "Send time at the write"). Several sockets per family, each with its receiver and its own tracker lock; targets hashed to a socket (each socket also has its own 16-bit sequence space) | the socket's spin lock in `perf`; contention in the mutex profile; D3 above A1 | A1–A3, D3, F1 |
| 4 | Nonce generator per shard or per Ping, not under the engine lock | ChaCha8 under the lock in the mutex profile | A1 |
| 5 | Kernel receive timestamps (`SO_TIMESTAMPNS`) for the RTT, and the read delay (read time − kernel time) as a histogram: accuracy first; `recvmmsg` (2) is then safe. Done: see below | RTT p99 growth in B1; F1's 10 % late at 1.4 cores | A1, F1 |
| 6 | `sendmmsg` through a sender goroutine, only if sends dominate after 1–3 (it changes when each packet leaves) | `sendmsg` share | A1, B1 |
| 7 | PGO from the A1 profile (`nix run .#pgo-profile`) | none needed | all of A |
| 8 | Host: interrupt coalescing, `busy_read`, RSS channels, `rmem` | softirq share, RTT tail | B1, E1 |
| 9 | Fewer allocations per Ping (below) | GC above about 5 % of CPU in A5-c1 | A5 |
| 10 | State per Ping not sized by its count: one `pending` with a generation number and channels of 1, since a Ping waits for one packet at a time | about 250 B per packet allocated up front: 4 GB of heap in A1-10k, 18 GB in A1-65k at count 1,000 | A1, A5-c1000 |
| 11 | Nothing that allocates or draws random numbers under `e.mu` (the tracker's map per address, the nonce): a long hold turns the mutex into a convoy | `sendPacket` holds 83 % of the mutex delay in F1 at 55k a second, 1.4 cores busy | F1, A5, E1 |

### Allocations per Ping

Measured on `84c8cfa` with `BenchmarkEngineFleet` and an allocation
profile: no allocation per packet (`TestHotPathAllocs`), about 17 per Ping,
about 2.8 KB at 5 packets, plus about 120 B per packet of the Ping. That only
matters for short Pings (blackbox sends one packet per Ping), and in the
blackbox runs the engine's share of allocation was small (2.5 KiB of 117 KiB
per probe). Where a `sync.Pool` can and cannot help:

| what | share of bytes | can it be pooled? |
|---|---|---|
| `success` / `failed` channels | 28 % | not as they are: the receiver sends after it unlocks, so a late send would reach the next Ping that got the channel; needs a generation check |
| `pending` slice | 22 % | not as it is: the expirer can hold a `*pending` after the Ping returned; same fix |
| the tracker's map per address | 2 allocations | yes: it is cleared under the lock in `deleteAddr` |
| `context.WithCancel` + `AfterFunc` | 5 allocations | better removed than pooled: select on the engine's context directly |
| `Result.RTTs`, `HopLimits` | 5 % | no: the caller keeps them; only a `PingInto(*Result)` would avoid them |

Tests for candidate 9, when it is built:

`TestPingAllocs` (fake-success mode)

| kind | description | expected |
|---|---|---|
| positive | count 1 | at most the new pinned number of allocations (target about 6, from 17) |
| positive | count 1000 | the same as count 1: nothing per packet |
| boundary | count 0 | returns at once; nothing taken from or left in a pool |
| corner | two Pings in a row to one address | the second gets the pooled state |

`TestPooledReuse` (run under `-race`)

| kind | description | expected |
|---|---|---|
| corner | a late reply after its Ping returned, then a new Ping to that address | not delivered to the new Ping; counted as rejected |
| corner | the expirer holds an entry while its Ping returns | not used after it went back to the pool; race detector clean |
| negative | the caller keeps a `Result`, then runs another Ping | the kept `Result` is unchanged |
| corner | a Ping cancelled with every packet outstanding | its pooled state comes back empty |

### Seen in the smoke runs

On 2 CPUs (hp1 still isolated), 15 s measured. Not results: they show what
to look at first.

- About 15 µs of CPU per packet; 2 CPUs carry about 130,000 echo requests a
  second, with 1,000 targets queueing to an RTT of 7 ms (A1-1k, D1).
- **Replies after the timeout counted as successes.** F1 (5 ms timeout) on a
  saturated engine reported RTTs up to 250 ms as replies: the expirer ran
  late, the reply came first and was accepted. Confirmed on 8 CPUs and
  fixed (below).
- F1 also showed 13,770 drops on the engine's socket queue.
- F6: every request failed at once with an ICMP error (1.64 million), none at
  the timeout. F8: replies stopped for the 30 s the route was gone and came
  back at once. F9: `Close` under load took 0.03–0.11 s.

### First pass on 8 CPUs (2026-12-23)

hp1 after `kexec.sh` (8 CPUs, no isolation); hp2 and hp3 still isolated.
Engine `84c8cfa`, 2 runs per row, every run valid.

| row | targets | sent/s | µs CPU per packet | CPU cores | RTT p50 | RTT p99 | success | socket drops |
|---|---|---|---|---|---|---|---|---|
| A1-1 | 1 | 21,169 | 30.7 | 0.65 | 42 µs | 56 µs | 100 % | 0 |
| A1-10 | 10 | 133,025 | 15.0 | 1.99 | 52 µs | 141 µs | 100 % | 0 |
| A1-100 | 100 | 177,276 | 15.4 | 2.74 | 529 µs | 807 µs | 100 % | 0 |
| A1-1k | 1,000 | 135,802 | 20.1 | 2.73 | 7.2 ms | 12.2 ms | 100 % | 0 |
| A1-10k | 10,000 | 109,175 | 23.3 | 2.54 | 89 ms | 98 ms | 92.2 % | 36,000 |
| A1-65k | 65,536 | (none: no Ping ended) | | | | | | 4.0 M |

- **The ceiling is about 180k requests a second at 2.7 cores, of 8.** Past
  100 targets the rate falls and CPU per packet rises, and the CPU never
  goes past about 2.7 cores: something serialises, not the CPU count.
  Beyond the ceiling a closed loop only fills the receive path: RTT becomes
  targets ÷ rate (1,000 / 136k = 7.4 ms), and at 10k targets the socket
  queue overflows.
- **Heap is sized by count, not by what is in flight:** 0.5 GB at 1k
  targets, 4.2 GB at 10k, 18 GB at 65k with count 1,000; about 250 B per
  packet of every Ping, allocated when it starts (candidate 10). RSS stayed
  at 4.4 GB because most of it is never touched.
- **Replies read after their timeout were successes; fixed.** F1-sat (then
  F1: closed loop, 10k targets, 5 ms timeout) on `84c8cfa`: 45,354 replies
  counted as successes with RTTs of 168–189 ms. `handleReply` now leaves a
  reply read after the packet's expiry to the expirer, which reports the
  timeout, and counts it in `Engine.LateReplies()`: the same run gives no
  success and 338,917 late replies. RTT is still taken when the receiver
  reads the reply, so under load a reply that reached the host in time can
  be late; kernel timestamps (candidate 5) would separate the two.
- **Below the ceiling, open loop is slow.** F1 at 55k a second (open loop,
  10k targets, count 10), with or without the netem mix: RTT p50 0.4–0.8 ms
  and p99 4.7 ms, against 52 µs at 133k a second in A1-10, and about 10 % of
  replies late for a 5 ms timeout; 1.4 cores busy, no socket drops. The
  mutex profile has 376 s of waiting on `e.mu`, 83 % of it behind
  `sendPacket` (candidate 11). F1 sees about 5,500 Ping calls a second,
  A1-10 about 130: the cost per Ping, under the lock, is the suspect, to be
  checked with A5 and E1.

### Kernel timestamps on 8 CPUs (2026-12-23)

Same host state. One build (`84c8cfa` plus kernel timestamps, no batching),
timestamps on (the default) against `-kernel-timestamps=false`, 2 runs per
row, interleaved, every run valid. Compare on with off only: this build also
has the late-reply fix, so its rates are not those of the first pass.

| row | stamps | sent/s | µs CPU per packet | RTT p50 | RTT p99 | success | late | read delay p50 / p99 |
|---|---|---|---|---|---|---|---|---|
| A1-1 | on | 21,732 | 29.16 | 34 µs | 47 µs | 100 % | 0 | 8 / 16 µs |
| A1-1 | off | 21,746 | 28.77 | 42 µs | 55 µs | 100 % | 0 | |
| A1-100 | on | 204,070 | 13.43 | 238 µs | 850 µs | 100 % | 0 | 256 / 512 µs |
| A1-100 | off | 204,636 | 13.24 | 446 µs | 1.11 ms | 100 % | 0 | |
| A1-1k | on | 149,131 | 18.52 | 115 µs | 366 µs | 100 % | 0 | 8 / 16 ms |
| A1-1k | off | 152,206 | 18.37 | 6.3 ms | 9.9 ms | 100 % | 0 | |
| A1-10k | on | 124,222 | 21.15 | 93 µs | 328 µs | 95.4 % | 0 | 131 / 131 ms |
| A1-10k | off | 126,021 | 21.03 | 75 ms | 95 ms | 95.2 % | 357,409 | |
| F1 | on | 55,390 | 23.96 | 136 µs | 1.61 ms | 84.3 % | 0 | 0.2 / 8 ms |
| F1 | off | 55,395 | 23.75 | 406 µs | 4.64 ms | 84.9 % | 59,614 | |
| F1 no mix | on | 55,331 | 23.70 | 183 µs | 2.13 ms | 93.4 % | 0 | 0.5 / 8 ms |
| F1 no mix | off | 55,327 | 23.78 | 709 µs | 4.72 ms | 93.5 % | 136,519 | |

Read-delay quantiles are bucket upper bounds (powers of 2 µs).

- **Cost: within the gate.** Timestamps add 0.4–1.4 % CPU per packet
  (largest at A1-1 and A1-100) and change the rate by at most 2 % (A1-1k);
  F1 no mix is 0.3 % cheaper, so that much is noise. Phase 3 goes ahead.
- **RTT is now the wire's.** In closed loop the queue moves out of the RTT
  and into the read delay: A1-1k's p50 falls from 6.3 ms to 115 µs, with an
  8 ms read delay; A1-10k's from 75 ms to 93 µs, with 131 ms. Even A1-1 sheds
  8 µs, the receiver's wake-up.
- **No reply arrived after its timeout.** With stamps, late is 0 in every
  row: all of the 60k–360k late replies per run without them reached the
  host in time and were read late.
- **Success did not rise.** F1 stays at 84 %, F1 no mix at 93.4 %. The
  replies that counted as late now find their packet already reported by the
  expirer (a loss, by the "arrival decides, no grace" rule) instead. In F1
  no mix, 3.1 M of 3.3 M replies were matched, and 2.9 % of them were read
  more than 4 ms after they arrived, against a 5 ms timeout. The loss is the receive backlog
  during F1's bursts (10k Pings send together every 200 ms), and only a
  faster receive path (phase 3) or a grace period would recover it.
- **A1-10k had socket drops with stamps on** (4,400–4,800 a run, none off).
  The socket queue was full either way (131 ms read delay); the timestamp
  control message may tip it over. Not followed up.

### Receive batching on 8 CPUs (2026-12-23)

Same host state. One build (the above plus `recvmmsg`), batch 32 (the
default) against `-receive-batch 1`, 2 runs per row, interleaved, every run
valid. Timestamps on in both.

| row | batch | sent/s | µs CPU per packet | CPU cores | RTT p50 | RTT p99 | success | late | read delay p50 / p99 | socket drops a run |
|---|---|---|---|---|---|---|---|---|---|---|
| A1-1 | 32 | 22,025 | 28.07 | 0.62 | 35 µs | 47 µs | 100 % | 0 | 8 / 16 µs | 0 |
| A1-1 | 1 | 19,459 ¹ | 29.19 | 0.57 | 34 µs | 85 µs | 100 % | 0 | 8 / 16 µs | 0 |
| A1-100 | 32 | 211,504 | 11.08 | 2.34 | 401 µs | 1.19 ms | 100 % | 0 | 16 / 128 µs | 0 |
| A1-100 | 1 | 200,368 | 13.73 | 2.75 | 215 µs | 797 µs | 100 % | 0 | 256 / 512 µs | 0 |
| A1-1k | 32 | 173,373 | 13.66 | 2.37 | 5.7 ms | 22.5 ms | 100 % | 0 | 16 / 256 µs | 0 |
| A1-1k | 1 | 147,749 | 18.64 | 2.75 | 114 µs | 354 µs | 100 % | 0 | 8 / 16 ms | 0 |
| A1-10k | 32 | 155,449 | 16.09 | 2.50 | 62 ms | 69 ms | 76.4 % | 11,650 | 16 µs / 1.5 ms | 0 |
| A1-10k | 1 | 123,575 | 21.21 | 2.62 | 92 µs | 326 µs | 95.2 % | 0 | 131 / 131 ms | 770–4,640 |
| F1 | 32 | 55,365 | 21.33 | 1.18 | 151 µs | 1.79 ms | 87.5 % | 592 | 16 µs / 4 ms | 0 |
| F1 | 1 | 55,384 | 24.12 | 1.34 | 137 µs | 1.68 ms | 83.5 % | 0 | 192 µs / 8 ms | 0 |
| F1 no mix | 32 | 55,350 | 20.74 | 1.15 | 177 µs | 1.84 ms | 99.9 % | 124 | 32 µs / 8 ms | 0 |
| F1 no mix | 1 | 55,326 | 23.81 | 1.32 | 183 µs | 2.14 ms | 92.6 % | 0 | 512 µs / 8 ms | 0 |

¹ One run of the two at 17,087 a second (p99 123 µs); the other 21,832.

- **Cheaper per packet.** Batch 32 takes 12–14 % less CPU per packet in F1,
  19 % in A1-100, 24–27 % in A1-1k and A1-10k; A1-1, one reply at a time,
  gains 4 %. The batch-1 rows match phase 2's timestamps-on rows.
- **F1 without the mix: 92.6 % → 99.9 %.** The receivers drain F1's bursts
  fast enough that the expirer no longer reports replies still queued (read
  delay p50 512 → 32 µs). With the mix, 83.5 → 87.5 %; the rest are the
  mix's own losses and delays, now counted as late (592) where they arrive
  while the packet is outstanding.
- **The ceiling moved, a little.** A1-100 rises 6 % to 212k a second and
  A1-1k 17 % to 173k, on fewer cores (2.3–2.5): the receive path was not the
  only thing serialising, and what is left is on the send side.
- **Past the ceiling, the queue moves to the send side.** In closed loop
  the time per round is fixed by the target count (Little's law), and with
  the receive queue gone (A1-1k read delay p99 16 ms → 256 µs) it shows in
  the RTT instead: A1-1k's p50 is 5.7 ms. The send time is taken under `e.mu`
  before the packet is written, so a Ping goroutine waiting to be scheduled
  or for the socket's write lock adds to the RTT. In A1-10k (100 ms timeout)
  that wait passes the timeout for a quarter of the packets: every reply
  reaches the host (kernel in = out, 155k a second), but only 118k a second
  match a packet not yet reported, as with batch 1. Success is 76 % against
  95 %; the success rate per second is the same, and batch 1 hid its
  backlog in the socket queue, where arrival times excuse it, and lost some
  of it as socket drops.
- **Next:** take the send time when the packet is written (after
  `WriteTo`, or a kernel transmit timestamp) so that RTT is the wire's on
  both sides, then the send-side serialisation (candidates 3 and 11).

### Send time at the write on 8 CPUs (2026-12-23)

The RTT now counts from when the write of the request returned (a stamp
after `WriteTo`, stored atomically in the pending entry), and the wait from
registration to then is a new histogram, `Engine.WriteDelays()`
(`write_delay` in the summary, `wd_p50_us` and `wd_p99_us` in the CSV).
Registration still starts the timeout, so a request that waits to be written
still counts against it. A reply whose kernel time comes before the stored
write time (on loopback the reply is made inside the `sendto`) is timed from
registration and not counted as a write delay. Batch 32, stamps on, 2 runs
a row (`results/2026-12-23-wstamp`), against the batch-32 runs above:

| row | sent/s | µs CPU/packet | RTT p50 / p99 µs | success % | write delay p50 / p99 µs |
|---|---|---|---|---|---|
| A1-1 | 21,940 (22,025) | 28.12 (28.07) | 30 / 42 (35 / 47) | 100 | 8 / 8 |
| A1-100 | 209,608 (211,504) | 11.12 (11.08) | 109 / 339 (401 / 1,192) | 100 | 512 / 2,048 |
| A1-1k | 169,281 (173,373) | 13.89 (13.66) | 92 / 336 (5,669 / 22,479) | 100 | 8,192 / 32,768 |
| A1-10k | 154,800 (155,449) | 16.11 (16.09) | 79 / 310 (62,390 / 68,682) | 76.3 (76.4) | 65,536 / 131,072 |
| F1 | 55,352 | 21.45 (21.33) | 46 / 306 (151 / 1,794) | 87.5 (87.5) | 96 / 2,048 |
| F1 no mix | 55,340 | 20.82 (20.74) | 48 / 308 (177 / 1,843) | 99.87 (99.89) | 128 / 2,048 |

- **The RTT is the wire's.** p50 is 46–109 µs in every row, whatever the
  load; the backlog shows as write delay (A1-1k p50 8 ms, A1-10k 65 ms with
  p99 past the 100 ms timeout, which is why a quarter of A1-10k times out).
- **No cost:** within ±2 % per packet, inside the run-to-run spread.
- **Where the write delay goes:** the profiled A1-1k run's block profile is
  97.7 % `internal/poll.(*fdMutex).rwlock` from `WriteTo`: Go lets one
  write at a time through a socket. `e.mu`'s delay is 119 s against
  56,311 s of it. In the CPU profile the write takes 18.2 s of 20 s, 0.91
  cores, at about 165k a second: 5.5 µs a write, so one socket cannot write
  much more than 180–200k a second. That is the ceiling of every A1 row.
- **F1** (open loop, 1.2 cores) does not reach it: its blocking is all in
  the Pings' waits, and its mutex delay is still `sendPacket` (48 %) and
  `finishPing` (23 %).
- **Next:** several sockets per family (candidate 3). Each has its own
  write lock in Go and in the kernel, so the writes run in parallel.
  Candidate 11 (less under `e.mu`) matters less than the profile before
  batching suggested; `sendmmsg` (6) would cut the cost of each write but
  still one at a time per socket.

## Unit tests

`cd bench/load && go vet ./... && go test -race ./...`;
`cd bench/blackbox && go test -race ./...`;
`shellcheck -x *.sh` in each directory.

`TestBuildTargets`

| kind | description | expected |
|---|---|---|
| positive | 1,000 targets from a /22 | all distinct, inside it, last `10.20.3.231` |
| positive | two prefixes | 500 each, interleaved: second target from the second prefix |
| positive | 10 % dead | 10 of 100 from the dead prefix |
| positive | dual stack | IPv4 and IPv6 in turn |
| boundary | a /16 with 65,536 | first `.0.0` and last `.255.255` included |
| boundary | zero targets | empty |
| negative | 257 from a /24 | `ErrRangeTooSmall` |
| negative | IPv6 prefix with family 4 | error |
| negative | family 46 with one family | error |
| negative | negative count | error |
| negative | dead share without a dead prefix | error |
| corner | IPv6 /64 with 65,536 | last `fd20:20::ffff`, no overflow |

`TestSchedule`

| kind | description | expected |
|---|---|---|
| positive | 10k targets every 100 ms | 100k a second offered; starts spread |
| positive | 4 targets every 100 ms | starts 0, 25, 50, 75 ms |
| boundary | interval 0 | rate 0 (closed loop), all start at once |
| boundary | one target | starts at once |
| negative | negative interval | error |
| negative | no targets | error |
| corner | more targets than nanoseconds in the interval | starts non-decreasing, all inside the interval |
| corner | 65,536 targets over 39 hours | no overflow |

`TestHistogram`

| kind | description | expected |
|---|---|---|
| positive | 1 to 100,000 µs | p50, p99, p99.9, max within 1 % |
| positive | concurrent adds | none lost |
| boundary | empty | 0 |
| boundary | one sample | every quantile is that sample |
| corner | 1 µs and 1 hour together | both kept |
| corner | under 128 ns | exact |
| negative | negative duration | counted as 0 |

`TestHistMerge`

| kind | description | expected |
|---|---|---|
| positive | two halves | count and max of both |
| boundary | merge an empty histogram | unchanged |
| corner | merge into an empty histogram | the other's values |

`TestHistIndex`

| kind | description | expected |
|---|---|---|
| boundary | 0, 127, 128 | in range, bucket middle within 0.8 % |
| positive | 150 µs, 200 ms | within 0.8 % |
| corner | 2⁴⁰ − 1, largest duration | in range, within 0.8 % |

`TestMatrix`: every row valid, ids unique, a description and an expected
outcome each, key rows present.

`TestRowValidate`

| kind | description | expected |
|---|---|---|
| positive | the base case | valid |
| positive | two responders, 131,072 targets, count 1 | valid |
| boundary | a Ping of exactly 2 s | valid |
| negative | a Ping of over 2 s | "one Ping takes" |
| negative | dead targets wait out the timeout | "one Ping takes" |
| negative | 65,537 targets on one responder | "targets" |
| negative | unknown mix | "unknown mix" |
| negative | mix with its own delay | "own delay" |
| negative | unknown special | "unknown special" |
| negative | unknown backend | "unknown backend" |
| negative | `reorder` without a delay | "reorder needs a delay" |
| negative | family 5 | "family" |
| corner | id with a slash | "slash" |

`TestClosedCount`

| kind | description | expected |
|---|---|---|
| positive | 1 target, 8 CPUs | 100 |
| positive | 10,000 targets, 8 CPUs | 30 |
| positive | 10,000 targets, 2 CPUs | 20 |
| boundary | 16 CPUs: no more than 3 count | 30 at 10,000 targets |
| boundary | 300,000 targets | 1 |
| corner | 65,536 targets, 1 CPU | 1 |

`TestLivePrefixes`

| kind | description | expected |
|---|---|---|
| positive | hp2, IPv4 | `10.20.0.0/16` |
| positive | both responders, IPv6 | `fd20:20::/64`, `fd30:30::/64` |
| positive | dual stack on hp2 | both of hp2's |
| corner | unreachable rows | `10.22.0.0/16` |

`TestFloorFor`

| kind | description | expected |
|---|---|---|
| positive | 50 ms, no jitter | 49.5 ms |
| positive | 20 ms, 3 ms jitter | 7.5 ms |
| boundary | no delay | no floor |
| boundary | 1 ms, the smallest delay | 0.5 ms |
| corner | jitter over a quarter of the delay | no floor |

`TestImpossibleRTT`

| kind | description | expected |
|---|---|---|
| positive | RTT above the floor | possible |
| negative | RTT below the floor | impossible |
| boundary | RTT equal to the floor | possible |
| corner | no floor | never impossible |

`TestRowFloors`: the `late` mix has a 49.5 ms floor in band 0 only; one 20 ms
delay gives 19.5 ms in every band. `TestWriteEnv`: D1's assignments for
`run.sh`.

`TestValidity`

| kind | description | expected |
|---|---|---|
| positive | all counters agree | valid |
| positive | two responders, both fine | valid |
| negative | responder answered fewer than it received | "answered 10 fewer" |
| negative | responder NIC out of buffers | "responder NIC" |
| negative | responder softirq above 80 % | "responder CPU" |
| negative | engine host not sampled | "not sampled: engine host" |
| negative | responder not sampled | "not sampled: hp3" |
| boundary | softirq exactly 80 % | valid |
| negative | no Ping ended in the measured time | "no Ping finished" |
| boundary | one Ping ended | valid |
| corner | more replies than requests (`netem duplicate`) | valid |

`TestWindowShare`

| kind | description | expected |
|---|---|---|
| positive | Ping inside the window | 1 |
| positive | half inside | 0.5 |
| positive | Ping four times the window | 0.25 |
| boundary | Ping exactly the window | 1 |
| negative | before the window | 0 |
| negative | after the window | 0 |
| corner | no duration, inside | 1 |
| corner | no duration, at the window's end | 0 |
| corner | no duration, at the window's start | 1 |

`TestSpread`

| kind | description | expected |
|---|---|---|
| positive | 0.5 s to 2.5 s | 0.25, 0.5, 0.25 |
| positive | inside one second | 1 in that second |
| boundary | exactly one second | 1 |
| corner | no duration | 1 in its second |

`TestRun` (scripted fake engine)

| kind | description | expected |
|---|---|---|
| positive | live targets | all answered; RTT p50 150 µs; packets = count × Pings within 2 % |
| positive | 50 % dead | dead counted apart, none answered; live 100 % |
| positive | rejected and late replies | some counted, not those of the warm-up |
| positive | read delays | some, all in the fake's bucket, not those of the warm-up |
| negative | an engine without the newer counters | no read delay, no late; rejected counted |
| positive | open loop | 200 a second offered; Pings made |
| boundary | no warm-up | still counts |
| negative | no targets | error |
| corner | floor above the RTT | every recorded RTT impossible |
| corner | Pings the runner cancels at the end | their packets counted; no ping errors; no whole Pings |
| corner | engine closed | one Ping per target, then stop |
| corner | a failing Ping | backs off: at most one try per 10 ms per target |

`TestRunWithEngine` (the real engine in fake-success mode)

| kind | description | expected |
|---|---|---|
| positive | replies counted | 100 % success; about one RTT per reply |
| corner | `Close` in the measured time | `Close` under 1 s; the run still lasts the full measured time |

`TestDelta`

| kind | description | expected |
|---|---|---|
| positive | window inside the samples | the rise |
| positive | window between samples | the outer samples are used |
| boundary | window on the first and last sample | the rise |
| negative | window starts before the samples | not ok |
| negative | window ends after them | not ok |
| negative | key missing at one end | not ok |
| corner | counter went down | not ok |
| corner | no samples | not ok |

`TestRate`

| kind | description | expected |
|---|---|---|
| positive | window inside a wider span | divided by the samples' span |
| boundary | window equal to the span | the same |
| negative | window not covered | not ok |
| corner | both ends on one sample | not ok |

`TestSoftirqMaxPct`

| kind | description | expected |
|---|---|---|
| positive | two CPUs | the busier one's share (80 %) |
| boundary | one sample | 0 |
| negative | no per-CPU counters | 0 |
| corner | the all-CPU total | not taken for one CPU |

`TestLoadRun` (a run directory in a temporary directory)

| kind | description | expected |
|---|---|---|
| positive | a whole run | CPU per packet, cores, GC share, socket drops, maxima, kernel rate, responder softirq |
| negative | responder dropped requests | "answered 1000 fewer" |
| negative | responder NIC dropped | "responder NIC hp2 dropped 12" |
| negative | engine host not sampled over the window | "not sampled: engine host" |
| corner | responder collect file empty | "not sampled: hp2" |
| negative | no Ping ended | "no Ping finished" |
| positive | read delay columns | p50 and p99 in the CSV |
| negative | no read delays | the two columns empty |

`TestReadDelaySummary`

| kind | description | expected |
|---|---|---|
| positive | growth between the snapshots | N 100; p50 1 µs, p99 2 µs; max 2 µs |
| positive | no warm-up snapshot | the end counts as is |
| boundary | nothing counted | N 0; quantiles 0 |
| boundary | p99 on the edge of a bucket | the lower bucket |
| corner | delays past the last bound | counted in `over`, as the last bound |
| negative | engine without a histogram | nil |
| negative | counts do not fit the bounds | nil |
| negative | snapshots of different sizes | nil |

`TestWriteReadDelays` (`/metrics`)

| kind | description | expected |
|---|---|---|
| positive | three buckets | cumulative, then `+Inf`, count, sum 0 |
| boundary | all zero | every line, all 0 |
| negative | counts do not fit the bounds | nothing |

In the engine:

`TestLateReply` (`late_reply_internal_test.go`, synctest; the reply is
injected while the expirer still sleeps)

| kind | description | expected |
|---|---|---|
| positive | reply half way to the timeout | success; 0 late |
| boundary | reply read exactly at the expiry | success; 0 late |
| boundary | reply 1 ns after the expiry | timeout; 1 late |
| negative | reply 250 ms late, as seen under load | timeout; 1 late |
| corner | late reply that does not match | timeout; 1 rejected, 0 late |
| positive | kernel time: arrived before the expiry, read 250 ms after | success; 0 late; 1 read delay |
| boundary | kernel time: arrived exactly at the expiry, read later | success |
| negative | kernel time: arrived 1 ns after the expiry | timeout; 1 late |
| corner | kernel time after the read (clock stepped) | the read time is used: timeout; 1 late |

`TestParseRxCmsgs` (`rxcmsg_internal_linux_test.go`; also 0 allocations)

| kind | description | expected |
|---|---|---|
| positive | IPv4 TTL, then timestamp | hop 57; kernel time |
| positive | IPv6 hop limit, then timestamp | hop 63; kernel time |
| positive | timestamp only | hop -1; kernel time |
| positive | TTL only (stamps off) | hop 57; no kernel time |
| positive | `SO_TIMESTAMPNS_NEW` type | kernel time |
| negative | empty | hop -1; none |
| negative | header length past the buffer | hop -1; none; no panic |
| negative | fewer bytes than a header | hop -1; none |
| boundary | timestamp of 15 bytes | none |
| corner | unknown message before the timestamp | skipped; kernel time |
| corner | header shorter than a header | ends the walk |

`TestArrivalTime`

| kind | description | expected |
|---|---|---|
| positive | kernel time 100 µs before the read | kernel time |
| boundary | kernel time equals the read | kernel time |
| boundary | kernel time equals the send | kernel time (RTT 0) |
| negative | no kernel time | read time |
| negative | kernel time after the read (clock stepped back) | read time |
| corner | kernel time 1 ns before the send | read time |

`TestReadDelayBucket`

| kind | description | expected |
|---|---|---|
| boundary | 0; exactly 1 µs | bucket 0 |
| boundary | 1 µs + 1 ns; exactly 2 µs | bucket 1 |
| positive | 300 µs | bucket 9, (256, 512] µs |
| boundary | exactly the last bound (2.1 s) | bucket 21 |
| boundary | 1 ns past it; an hour | the overflow bucket |
| negative | below zero | bucket 0 |

`TestReadDelays`

| kind | description | expected |
|---|---|---|
| negative | nothing recorded | all 0 |
| positive | both families and receivers | summed |
| corner | receiver index out of range | not counted |
| corner | a write delay | not a read delay |

`TestWriteDelays`

| kind | description | expected |
|---|---|---|
| negative | nothing recorded | all 0 |
| positive | both families | summed, 3 µs and 5 ms buckets |
| corner | a read delay | not a write delay |
| corner | receiver index out of range | not counted |

`TestWireSend` (which send time the RTT counts from)

| kind | description | expected |
|---|---|---|
| positive | written 100 µs after registration | write time, true |
| boundary | written at registration | write time, true |
| boundary | written at the arrival | write time, true |
| negative | write time not stored | registration, false |
| negative | write time 1 ns after the arrival | registration, false |
| corner | write time before registration (clock stepped back) | registration, false |

`TestLateReply` gains: written 200 ms after registration → RTT 799 ms, one
write delay (boundary: written at the arrival → RTT 0; negative: not stored →
RTT from registration; corner: stored after the arrival → RTT from
registration; corner: a late reply's write delay is not counted).
`TestHandleBatch` writes every request 1 ms after registration: both paths
count 2 write delays. `TestReceiveBatchLoopback` checks no more write delays
than replies. Harness: `TestRun` counts write delays inside the measured time
only, `TestLoadRun` (report) puts `wd_p50_us` and `wd_p99_us` after the read
delay columns.

`TestErrQueueOOBSize` gains: the error-queue buffer holds an IPv6 error with
the timestamp first (fits), and the size before timestamps does not.

`TestKernelTimestampsLoopback` (real sockets; skipped without ping sockets)

| kind | description | expected |
|---|---|---|
| positive | stamps on, 10 IPv4 pings | 10 successes; 10 read delays |
| positive | stamps on, 10 IPv6 pings | 10 successes; 10 read delays |
| negative | stamps off | 10 successes; 0 read delays |

`TestDecodeBatch` (`rxbatch_internal_linux_test.go`; also 0 allocations)

| kind | description | expected |
|---|---|---|
| negative | no messages | none |
| positive | one IPv4 reply with TTL and timestamp | bytes, hop 57, kernel time, address |
| positive | a full batch with mixed stamps | each slot decoded on its own |
| boundary | message longer than the buffer | cut to 200 bytes |
| corner | IPv4-mapped source | unmapped |
| corner | link-local source | keeps its zone |
| corner | unusable source (other family, short name) | invalid address; the rest decoded |

`TestHandleBatch` (synctest; one batch read 250 ms after the expiry, and the
same replies one at a time through `handleReplyMsg`: the same outcome)

| kind | description | expected |
|---|---|---|
| positive | arrived before the expiry (stamped) | success |
| negative | no kernel time, read after the expiry | timeout; late |
| negative | arrived 1 ns after the expiry | timeout; late |
| negative | wrong length | timeout; rejected |
| corner | unknown sequence | ignored; that Ping times out |
| corner | duplicate of the first reply | ignored |
| corner | too short to parse | ignored |
| boundary | arrived exactly at the expiry | success |

The whole batch counts 2 late, 1 rejected and 3 read delays.
`TestHandleBatchAllocs`: 0 allocations per batch of 32.

`TestReceiveBatchLoopback` (50 loopback addresses × 20 pings at once)

| kind | description | expected |
|---|---|---|
| positive | batch 32 (the default) | 1,000 successes; 1,000 read delays |
| boundary | batch 1 | the same |
| boundary | batch 1,024 | the same |

`TestWithReceiveBatch`: 1, 32 and 1,024 accepted; 0, 1,025 and −1 rejected.

In `bench/blackbox`, for the collector:

`TestParseICMPSockets`

| kind | description | expected |
|---|---|---|
| positive | two sockets | drops summed, largest receive queue |
| boundary | header only | 0 and 0 |
| negative | empty file | error |
| negative | drops do not parse | error |
| negative | queue field without a colon | error |
| negative | too few fields | error |
| corner | blank line between sockets | skipped |

`TestParseCPUSoftirq`

| kind | description | expected |
|---|---|---|
| positive | total and two CPUs | seconds each |
| boundary | exactly eight fields | parsed |
| negative | no cpu lines | error |
| negative | softirq does not parse | error |
| corner | a short cpu line | skipped |

`TestParseEthtool`

| kind | description | expected |
|---|---|---|
| positive | kept and other counters | kept only, as `nic.<iface>.<name>` |
| boundary | one kept counter | parsed |
| negative | none of the counters (another driver) | error |
| negative | empty output | error |
| negative | a kept counter does not parse | error |
| corner | per-queue counters with similar names | not kept |

`TestCollectorSample` also checks the new keys from the test `/proc`.

## Limits

- Results are for these 4-core hosts and kernel 7.2.6.
- The responders are kernels: no slow, rate-limited or misbehaving hosts,
  apart from the `netem` and `nft` rows.
- With 2 runs per row in the first pass, differences of a few percent are
  inside the noise.
- Packets of a Ping that straddles the edge of the measured time are
  counted by an even spread over the Ping, not by their real send times.

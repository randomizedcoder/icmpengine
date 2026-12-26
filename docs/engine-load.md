# icmpengine under load on 25 GbE

A plan for finding the limits of icmpengine itself on the hp1–hp3 test bed,
and for testing changes that move them. To run any of it, see the runbook in
[`bench/load/README.md`](../bench/load/README.md); for what the changes did, see
[the experiments](./experiments/README.md).

**Status (2026-12-24):** the A1 ceiling is measured ([first
pass](#first-pass-on-8-cpus-2026-12-23), engine `84c8cfa`) and four changes
followed, the last raising it to 309k a second; the rest of the matrix has not been run.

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
| `bbcmp collect` (from `bench/blackbox`) | once a second: process CPU, `/metrics`, ICMP and IP counters, ping socket drops and queue (`/proc/net/icmp`, `icmp6`), softirq time per CPU, NIC counters from `ethtool -S`, and the length, limit and drops of each netem queue on the responders, and how far the system clock's rate is set off (`adjtimex`) |
| `experiment.sh`, `experiments/*.conf` | a comparison of variants: every pass and report of [an experiment](./experiments/README.md) |
| `build.sh`, `setup.sh`, `kexec.sh`, `run.sh`, `pass.sh`, `teardown.sh` | as in `bench/blackbox`; `teardown.sh` fails if a host is not left as it was found |

How to use them: [`bench/load/README.md`](../bench/load/README.md).

### Load

- **Closed loop** (interval 0): each target sends its next echo request as
  soon as the last one resolved. The rate is what the engine and the path
  give. This finds the ceiling.
- **Open loop** (interval above 0): each target is pinged once per interval,
  starts spread over one interval, so the offered rate is targets ÷ interval
  as long as replies come back within the interval. This measures cost and
  latency at a fixed rate. Until the H rows were added, a target did not wait
  out the interval after the last request of a Ping, so the open-loop rows sent
  more than their description says, by up to one interval per Ping: F1 sent
  55k a second, not 50k. All variants of an experiment did so alike.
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
  run; more replies than requests is fine, `netem duplicate` makes them). Up to
  0.001 % of them may be unanswered if the responder's kernel counted a failed
  send (`OutErrors`) for each: they count as lost Pings, against the engine;
- a responder's NIC counted `rx_out_of_buffer` or `rx_discards_phy`;
- a responder CPU spent more than 80 % in softirq in the measured time;
- a netem queue got to 90 % of its limit, or dropped a reply in a row without
  configured loss (netem counts loss and tail drops together);
- the system clock of the engine host, or in a row with netem that of a
  responder, was set more than 500 ppm off its normal rate: the first times the
  RTTs, the second netem's delays;
- the engine host, a responder, a row's netem queues or a clock was not sampled.

Runs from before the queues or clocks were sampled are not judged by them.

**Only echo replies go through netem.** The test links also carry the PTP
messages that set the responders' clocks, and netem times its delays by those
clocks. Up to `fa743d8` a row with one delay had netem as the root qdisc. That
delayed PTP too: phc2sys steered the clocks by up to 7 %, the delays went wrong
with them, and up to half of the RTTs came out "impossible". Now an nft rule
sends echo replies to a band with netem, and everything else takes a band
without. The mixes always worked that way, so no result in the
[experiments](experiments/README.md) up to 2026-12-24 is affected.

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
| H0 | 100k a second, 50k targets over hp2 and hp3, no delay | the control: few in flight |
| H1-50 | as H0, replies 50 ms late | about 5000 in flight; CPU per packet less than 10 % above H0 |
| H1-200 | as H0, replies 200 ms late | about 20000 in flight; CPU per packet less than 10 % above H0 |
| H2-20 | as H1-200, with 20 ms of jitter | about 20000 in flight, answered out of order; CPU per packet as H1-200 |
| H2-40 | as H1-200, with 40 ms of jitter | about 20000 in flight, answered out of order; CPU per packet as H1-200 |
| H3 | as H2-40, timeout 0.5, 1, 2, 5 or 10 s at random | requests go into the tracker out of order too; btree loses more than dary |
| H4 | as H2-40 with a timeout of 200 ms | half the replies late: 50 % success, no RTT above 200 ms, none impossible |
| H5 | as H0 with the internet mix, timeout 0.5, 1 or 2 s at random | 98 % success; RTT right in every band |
| H6 | as H3 in a closed loop with 60k targets | the ceiling with up to 60000 in flight |
| S1 | 10 % of 10k targets every 40 ms (25k a second), all of them for the middle 30 of 90 s (250k a second) | adaptive sockets grow within 2 s of the burst and shrink after it |
| S2 | as S1, but the others are off and on every 10 s | at most 2 changes of the number of sockets for each start and end of a burst |

5 runs per row for the rows that compare changes, 2 for the first pass:
45 rows × 2 × 75 s is about 2 hours, plus the 1-hour soak.

## Optimisation candidates

Each is one change, compared with the same rows over 5 runs with the
`bench-stat` tooling; kept if it gains at least 5 % and makes no other row
worse. None is assumed to help until a profile points at it.

| # | candidate | the signal that justifies it | rows |
|---|---|---|---|
| 1 | Do not reset the read deadline on every read; closing the socket already ends the receiver | runtime timer functions in the CPU profile | A1, B1 |
| 2 | `recvmmsg` (own `Syscall6` path, `WithReceiveBatch`, default 32), one `e.mu` hold per batch. **Done:** [results](./experiments/receive-batch.md) | `recvmsg` share in `perf`; few packets per wake-up | A1, A3, B1 |
| 3 | Several sockets per family (`WithSockets`), each with its receivers; targets hashed to a socket. **Done:** [results](./experiments/sockets.md); for the default see 13 | the socket's spin lock in `perf`; contention in the mutex profile; D3 above A1 | A1–A3, D3, F1 |
| 4 | Nonce generator per shard or per Ping, not under the engine lock | ChaCha8 under the lock in the mutex profile | A1 |
| 5 | Kernel receive timestamps (`SO_TIMESTAMPNS`) for the RTT, and the read delay (read time − kernel time) as a histogram: accuracy first; `recvmmsg` (2) is then safe. **Done:** [results](./experiments/kernel-timestamps.md) | RTT p99 growth in B1; F1's 10 % late at 1.4 cores | A1, F1 |
| 6 | `sendmmsg` through a sender goroutine, only if sends dominate after 1–3 (it changes when each packet leaves) | `sendmsg` share | A1, B1 |
| 7 | PGO from the A1 profile (`nix run .#pgo-profile`) | none needed | all of A |
| 8 | Host: interrupt coalescing, `busy_read`, RSS channels, `rmem` | softirq share, RTT tail | B1, E1 |
| 9 | Fewer allocations per Ping (below) | GC above about 5 % of CPU in A5-c1 | A5 |
| 10 | State per Ping not sized by its count: one `pending`, since a Ping waits for one packet at a time. **Done**: 2,528 to 1,216 bytes for a Ping of 10 packets, 172 KB to 41 KB for 1,000 (`BenchmarkPing`) | about 250 B per packet allocated up front: 4 GB of heap in A1-10k, 18 GB in A1-65k at count 1,000 | A1, A5-c1000 |
| 11 | Nothing that allocates or draws random numbers under `e.mu` (the tracker's map per address, the nonce): a long hold turns the mutex into a convoy | `sendPacket` holds 83 % of the mutex delay in F1 at 55k a second, 1.4 cores busy | F1, A5, E1 |
| 12 | Split the tracker and `e.mu` into shards by target address. **Done:** [design](./tracker-sharding.md) | with several sockets, the wait for `e.mu` is the largest left in A1-1k, with about 30 % of the CPU idle ([results](./experiments/sockets.md)) | A1, F1 |
| 13 | An engine that chooses its number of sockets by its load. **Done, and the default:** [how it works](./adaptive-sockets.md), [results](./experiments/auto-sockets.md) | no fixed number suits every load: 4 sockets double the ceiling, and cost 7 % more CPU per packet in F1 | A1, F1, H6, S1 |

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

### Experiments

Each has its own document with the question, the commands to repeat it, the
results and the conclusion; [the index](./experiments/README.md) lists them.

- [Kernel receive timestamps](./experiments/kernel-timestamps.md) (candidate 5):
  the RTT is now the wire's on the receive side, for about 1 % CPU.
- [Receive batching](./experiments/receive-batch.md) (candidate 2): 12–27 % less
  CPU per packet under load; the ceiling rises to 212k a second.
- [Send time at the write](./experiments/send-time.md): the RTT is the wire's on
  the send side too; the ceiling is the socket's write lock.
- [Several sockets per family](./experiments/sockets.md) (candidate 3):
  the ceiling rises to 309k a second with 2 sockets, and the next limit is
  `e.mu`.

## Unit tests

`nix build .#checks.x86_64-linux.load-test`, or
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
| positive | failed sends explain a few unanswered requests | valid |
| negative | failed sends explain only some of them | "answered 2 fewer" |
| negative | 0.1 % unanswered, all failed sends | "answered 1000 fewer" |
| boundary | exactly 0.001 % unanswered; one more | valid; "answered 11 fewer" |
| corner | failed sends, but every request answered | valid |
| corner | more failed sends than unanswered requests | valid |
| corner | one of two responders has unexplained ones | "responder hp3" |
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
| positive | failed sends of both families explain unanswered requests | valid; `resp_unanswered` is 5 |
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

`TestWithSockets`

| kind | description | expected |
|---|---|---|
| positive | 4 sockets | accepted |
| boundary | 1 | accepted |
| boundary | 64 | accepted |
| boundary | 65 | error |
| negative | 0 | error |
| negative | −1 | error |
| corner | option not given | 1 per family |

Each accepted row also has one read-delay and one write-delay histogram per
receiver of every socket.

`TestSocketIndex` (also 0 allocations)

| kind | description | expected |
|---|---|---|
| positive | 1,000 consecutive IPv4 addresses over 4 | 200–300 each |
| positive | 1,000 consecutive IPv6 addresses over 4 | 200–300 each |
| positive | one IPv4 address in each of 1,000 /24s over 8 | 80–170 each |
| boundary | n = 1 | all on socket 0 |
| boundary | n = 64 | every socket used, at most 40 each |
| corner | the same address every time | one socket |
| corner | n = 3, not a power of two | 270–400 each |

`TestOpenSocketsPartial` (4 sockets a family; opens fail by injection)

| kind | description | expected |
|---|---|---|
| positive | none fail | 4 and 4 open |
| negative | every IPv4 socket fails | IPv4 unavailable, IPv6 has 4 |
| boundary | only the last IPv4 socket fails | the first 3 closed, IPv4 unavailable, IPv6 has 4 |
| corner | the 3rd IPv4 socket fails and `WithSource` is IPv4 | `Start` fails, none left open |
| corner | the 3rd socket of both families fails | `Start` fails with the ping-group hint, none left open |

`TestSocketsLoopback` (real sockets; skipped without ping sockets)

| kind | description | expected |
|---|---|---|
| positive | 4 sockets, 50 IPv4 targets × 20 | 1,000 successes; each socket's receivers read the replies of the targets that hash to it |
| positive | 2 sockets, ::1 × 20 | 20 successes, on its socket |
| boundary | 1 socket, 50 IPv4 targets × 20 | 1,000 successes, all on socket 0 |

`TestSocketsClose` (3 s read deadline; `Close` within 1.5 s, no goroutine left)

| kind | description | expected |
|---|---|---|
| corner | 4 sockets with 4 receivers each, idle | prompt |
| corner | the same, during Pings | prompt |
| corner | closed while the receivers are still starting, 50 times | prompt |

`TestApplyDontFragmentSetsSockopt` gains: 2 IPv4 sockets → the option is set on
both.

`TestSocketsPerFamily` (`-sockets`): 4 and 1 → the engine is built; 0 and 65 →
error.

`TestSocketOptions` (`-sockets` and `-auto-sockets` together)

| kind | description | expected |
|---|---|---|
| positive | `-auto-sockets 4` | adaptive: starts with 1 |
| positive | `-sockets 4` | 4 |
| negative | `-auto-sockets 0` | error |
| negative | both flags | error |
| boundary | neither | 1 |
| boundary | `-auto-sockets 65` | error |

`TestActiveSpans` (`-burst-pct` and `-burst-period`, for S1 and S2)

| kind | description | expected |
|---|---|---|
| positive | one of the 10 % (S1, S2) | pings all the time |
| positive | S1, one of the others | only in the middle third of the measured time |
| positive | S2, one of the others: 90 s, period 10 s | 10–20, 30–40, 50–60 and 70–80 s |
| negative | no burst | all the time |
| boundary | the last of the 10 %, the first of the others | all the time; the middle third |
| boundary | 100 %; 1 target | all the time |
| boundary | the period is the whole time | the others never ping |
| corner | the time is not a multiple of the period | the last burst is cut at the end |
| corner | 10 % of 5 targets | exactly one all the time |

`TestValidateBurst`

| kind | description | expected |
|---|---|---|
| positive | 10 %; 10 % with a period of 10 s | accepted |
| negative | -1 %; 101 %; a negative period; a period without a burst | error |
| boundary | 0 %; 100 % | accepted |

`TestCheckPolicy` (`lib.sh`: the policy an engine is linked with)

| kind | description | expected |
|---|---|---|
| positive | `queue`, `standing`, `climb` | accepted |
| negative | a policy that this engine lacks | error |
| boundary | the start of a name, `clim` | error |
| corner | an engine without policies | error, not a silent build |

`TestExperimentDryRun`, for `@build NAME COMMIT [POLICY]`

| kind | description | expected |
|---|---|---|
| positive | a policy | `POLICY=climb` in front of `build.sh` |
| negative | five words; a policy that is not a word | error with the line |
| boundary | no policy | builds as before |

`TestWatchSockets` (a scripted number of sockets, synctest)

| kind | description | expected |
|---|---|---|
| positive | grows to 4 and shrinks to 1 | minimum, maximum, end, and each change with its time |
| negative | never changes | no changes |
| boundary | a change in the warm-up | listed, at a negative time; not in the minimum |
| boundary | a change after the measured time | not seen |
| corner | an engine that does not tell | none |

`TestExperimentDryRun` (`experiment.sh --dry-run`)

| kind | description | expected |
|---|---|---|
| positive | 2 variants, 2 runs | 4 passes, by repeat then variant, then 2 reports |
| positive | a profiled variant | once, after the measured ones |
| boundary | only comments and blank lines | error: no variants |
| boundary | 0 runs | error naming the line |
| negative | unknown experiment | error listing the known ones |
| negative | a missing field | error naming the line |
| corner | an override of two settings, no newline at the end | passed on whole |
| corner | two variants with one dir | error |

`TestExperimentFiles`: every conf file parses, uses rows of the matrix, and has
a document that the index links; every document has its conf file.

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

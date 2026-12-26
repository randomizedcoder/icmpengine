# Performance experiments

Each compares variants of the engine on the hp1–hp3 test bed. The
[runbook](../../bench/load/README.md) says how to prepare the hosts and read the
results; [engine-load.md](../engine-load.md) describes the test bed, the rows
(A1, F1 and so on) and how things are counted.

| experiment | date | conclusion |
|---|---|---|
| [Kernel receive timestamps](kernel-timestamps.md) | 2026-12-23 | The milliseconds were replies waiting to be read, not the network. Costs about 1 % CPU. On by default |
| [Receive batching](receive-batch.md) | 2026-12-23 | 12–27 % less CPU per packet; ceiling up to 212k a second. 32 by default |
| [Send time at the write](send-time.md) | 2026-12-23 | The rest of the wait is for the socket's write lock, which is the ceiling |
| [Several sockets per family](sockets.md) | 2026-12-24 | Ceiling up from 207k to 309k a second with 2 sockets, little more beyond 4. The next limit is `e.mu`. Default still 1 |
| [The tracker in shards](tracker-shards.md) | 2026-12-24 | With 4 sockets the ceiling rises 94 %, from 277k to 537k a second, and a packet costs 13 % less. No cost with 1 socket. The next limit is the socket's write lock |
| [Latency and jitter, the pilot](latency-jitter-pilot.md) | 2026-12-24 | The test bed holds 30,000 delayed replies per host without a drop. Found that netem was delaying PTP; fixed |
| [Latency and jitter](latency-jitter.md) | 2026-12-24 | `dary` stays the default; `btree` costs 7 % more, `wheel` is unfit for load. Shards double the ceiling with deep trees, to 288k a second. One socket loses replies |
| [One tracker entry per Ping](one-pending.md) | 2026-12-24 | 2–5 % less CPU per packet, ceiling up 5 %. Looking replies up by socket makes no difference under load |
| [Adaptive sockets, the calibration](auto-sockets-calibration.md) | 2026-12-24 | One run a row. No threshold changed. The mean queue has no value that is right for both 100 targets and a light load in bunches |
| [Adaptive sockets](auto-sockets.md) | 2026-12-24 | The standing queue wins and becomes the default, up to 4 sockets: within 4 % of the best fixed number in 7 of 8 rows, 18 % below it in A5-c1 |
| [Adaptive sockets, the final engine](auto-sockets-final.md) | 2026-12-25 | With the losing policies removed, the engine is within 0.5 % of what was measured |
| [Fewer sockets without losing replies, the calibration](shrink-loss-calibration.md) | 2026-12-25 | The receive buffer takes at least 60 ms from a quarter full to the first drop, so an engine that looks every 10 ms can go back in time. 2 sockets can overflow in H0 as well |
| [Fewer sockets without losing replies](shrink-loss.md) | 2026-12-25 | A try of fewer sockets lost replies in 11 of 12 cases, and now in none of 6, at no cost that shows. 2 sockets can still overflow without a try |
| [Growing before a receive buffer overflows, the calibration](grow-by-fill-calibration.md) | 2026-12-25 | 4 sockets hold the pulses that overflow 2 in H0: no drop, 42 % full at most. A light load in bunches stays below the limit |
| [Growing before a receive buffer overflows](grow-by-fill.md) | 2026-12-25 | Pulses no longer overflow the sockets in H0: drops in 5 of 6 runs before, in none of 6 now. Two rules failed: 2 sockets stay after a burst, since fixed, and H2-40 costs 2.8 % more CPU |
| [Scaling up and down, in cycles](scale-cycles.md) | 2026-12-25 | The way down is fixed: 1 socket 20 s after each burst. Not all rules hold: a burst that meets 1 socket can lose thousands of pings before the engine grows |
| [Scaling up and down for 4 hours](scale-cycles-soak.md) | 2026-12-26 | 120 cycles, each as fast as at first, 99.9998 % of the pings answered, and no leaks |
| [Growing when sends are slow, the calibration](slow-sends-calibration.md) | 2026-12-25 | A send that waits over 40 ms in 3 looks, 10 ms apart, shows a burst after 0.08 s at most, where the engine took 0.5 to 0.8 s, and never fires in a light load |
| [Growing when sends are slow](slow-sends.md) | 2026-12-25 | 2 sockets within 0.08 s of each burst, where it took up to 0.7 s, and at most 305 pings lost in 3 bursts, where it was up to 28,000, at no cost that shows |

## Adding one

1. `bench/load/experiments/NAME.conf`: the variants. `experiment.sh`'s header
   gives the format. Name the engines to compare with `@build` lines. A setting that has no flag yet needs one in `ieload` and
   in `run.sh`.
2. `docs/experiments/NAME.md`, with the headings of the others: Question,
   Change, Run it, Expect, Results, Conclusion. Write everything up to Expect
   before running it.
3. A line in the table above. `go test` in `bench/load` checks that the conf,
   the document and the link are all there.
4. Commit the engine change, build, and run from the clean commit, so that
   `params.env` names an engine that can be checked out again.
5. Fill in Results (date, directory, commit, kernel, Go version, table) and
   Conclusion, and commit them with each variant's `results.csv` and
   `summary.md`.

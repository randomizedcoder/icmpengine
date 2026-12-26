# Latency and jitter: the pilot

## Question

Can the test bed hold what [latency and jitter](latency-jitter.md) asks of it:
tens of thousands of delayed replies per responder, without a tail drop, and
with netem's delay and jitter being what was asked for? And how far apart are
two equal runs?

## Change

None to the engine: it runs the `shards` build (`a8dc8f9`) with 4 sockets and
the default backend, `dary`. New in the harness, and tried here for the first
time: several timeouts in one run (`-timeouts`), the H rows, `distribution
normal` on a single delay, and the netem queues and clock rates sampled once a
second.

## Run it

6 runs, about 8 minutes. Prepare the hosts as in the
[runbook](../../bench/load/README.md), then, from the top of the repository:

```sh
nix run .#load -- experiment latency-jitter-pilot --dry-run
nix run .#load -- experiment latency-jitter-pilot
```

The variants are in
[`latency-jitter-pilot.conf`](../../bench/load/experiments/latency-jitter-pilot.conf).

## Expect

Written before the run. The long experiment starts only if all four hold:

1. **H1-200:** RTT p50 at most 201 ms, and success at least 99.9 %. The RTT
   histogram's buckets are 1 ms wide there, so it cannot say more than that. It
   shows that the reply path of a responder can hold 10,000 delayed replies.
2. **H2-40:** the RTT's standard deviation is 40 ms ± 10 %, taken as
   (p90 − p50) / 1.2816.
3. **H6:** no queue at 90,000 packets or more, and no responder CPU above 80 %
   softirq. The root qdisc has one lock for all six transmit queues, so
   the responder could become the limit.
4. **H3, three times:** the spread of CPU per packet between equal runs. A
   difference between backends below that spread will be reported as no
   difference.

If 3 fails, H6 gets fewer targets until it passes, and both documents say so.

## Results

2026-12-24, `bench/load/results/2026-12-24-latency-jitter-pilot-3`, engine
`a8dc8f9`, harness `29eed18`, Linux 7.2.6 on hp1, Go 1.27.5. All 6 runs valid,
no netem drops, clocks within 18 ppm of their normal rate.

| row | sent/s | success | RTT p50 | RTT sd | impossible | fullest queue | responder softirq | µs CPU/packet |
|---|---|---|---|---|---|---|---|---|
| H1-200 | 99,999 | 100 % | 199.8 ms | – | 118 of 6.0M | 11,804 | 6 % | 26.56 |
| H2-40 | 99,966 | 100 % | 199.8 ms | 40.1 ms | 0 | 11,909 | 7 % | 29.21 |
| H6 | 287,363 | 99.99 % | 199.8 ms | 40.1 ms | 5 | 29,987 | 17 % | 18.93 |
| H3 | 99,966 | 100 % | 199.8 ms | 40.1 ms | 0 | 11,123 | 7 % | 29.03 |
| H3 | 99,978 | 100 % | 199.8 ms | 40.1 ms | 0 | 11,209 | 7 % | 28.94 |
| H3 | 99,967 | 100 % | 199.8 ms | 40.1 ms | 0 | 10,855 | 7 % | 29.03 |

1. **H1-200:** holds: p50 199.8 ms, success 100 %.
2. **H2-40:** holds: 40.1 ms.
3. **H6:** holds: 29,987 packets, 17 % softirq. The 0.01 % that failed goes with
   2,182 replies dropped at hp1's own socket queues, at the engine's ceiling.
4. **H3:** three equal runs are within 0.3 % in CPU per packet. That is one row,
   within a few minutes; the long run spreads its repeats over hours.

**The impossible RTTs that are left** are at most 13 ms short of the floor (half
of them under 0.5 ms). A likely cause is the send time, which is taken when the
write returns: a thread held up in between stamps late, and the RTT comes out
short. A reply matched to the wrong request could be short by any amount up to
the whole delay. This was not proven. H1-200 shows the most because its floor is
only 0.5 ms below the delay; with jitter the floor is 160 ms below the mean.

### The two pilots before it

Both found faults in the harness. Do not use their numbers.

| directory suffix | harness | what was wrong |
|---|---|---|
| `-pilot` | `a85a302` | sent 117k/s instead of 100k: a Ping did not wait out the interval after its last request. Fixed in `fa743d8` |
| `-pilot-2` | `fa743d8` | H1-200 had a p50 of 207 ms and 2.8M of 6.0M RTTs impossible: netem delayed PTP too, which steered the responders' clocks. Fixed in `29eed18`; see [Valid runs](../engine-load.md#valid-runs) |

The second fault was in the first pilot as well. The report called these runs
valid; with the clock check it no longer would.

## Conclusion

The test bed holds what latency-jitter asks of it, and that experiment can start
as designed, with H6 at 60,000 targets.

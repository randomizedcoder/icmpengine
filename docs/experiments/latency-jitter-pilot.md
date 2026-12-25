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

# Kernel receive timestamps

## Question

Under load the RTT was several milliseconds, and about 10 % of replies counted
as late. Is that the network, or replies waiting to be read? What does it cost
to find out?

## Change

`WithKernelTimestamps` (default on): the RTT and the timeout use the time the
kernel received the reply (`SO_TIMESTAMPNS`), and `Engine.ReadDelays()` counts
how long replies then wait to be read. Commit `e02cdc6`.

## Run it

24 runs, about half an hour. Prepare the hosts as in the
[runbook](../../bench/load/README.md), then:

```sh
cd bench/load
./experiment.sh kernel-timestamps --dry-run   # what it will do
./experiment.sh kernel-timestamps
```

The variants are in [`kernel-timestamps.conf`](../../bench/load/experiments/kernel-timestamps.conf).
Results go to `results/<date>-kernel-timestamps/<variant>/`; compare the `summary.md` of
each.

A repeat will not give the same RTTs as the table below. From `e02cdc6` on the
RTT also [counts from the write](send-time.md), so it no longer holds the wait
to send. Compare on with off within one repeat. `BATCH=1` in the conf turns off
[batching](receive-batch.md), which the engine did not have then.

## Expect

- CPU per packet within about 2 % of stamps off; more than that, and batching
  does not go ahead.
- RTT p99 in F1 far below 4.7 ms, with the read delay making up the
  difference.
- Late replies near 0, and F1's success rising towards 100 %.

## Results

2026-12-23, `results/2026-12-23-kts`, kernel 7.2.6, go1.27.3.
The engine measured was `84c8cfa` plus this change, not yet committed
(`ICMPENGINE_COMMIT=84c8cfa-dirty` in `params.env`), so that exact build cannot
be checked out.

hp1 without CPU isolation, 8 CPUs; hp2 and hp3 isolated. One build (`84c8cfa` plus kernel timestamps, no batching),
timestamps on (the default) against `-kernel-timestamps=false`, 2 runs per
row, interleaved, every run valid. Compare on with off only: this build also
has the late-reply fix, so its rates are not those of the [first
pass](../engine-load.md#first-pass-on-8-cpus-2026-12-23).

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

## Conclusion

- **Cost: within the gate.** Timestamps add 0.4–1.4 % CPU per packet
  (largest at A1-1 and A1-100) and change the rate by at most 2 % (A1-1k);
  F1 no mix is 0.3 % cheaper, so that much is noise. Batching goes ahead.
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
  faster receive path ([batching](receive-batch.md)) or a grace period would recover it.
- **A1-10k had socket drops with stamps on** (4,400–4,800 a run, none off).
  The socket queue was full either way (131 ms read delay); the timestamp
  control message may tip it over. Not followed up.

Led to: [receive batching](receive-batch.md).

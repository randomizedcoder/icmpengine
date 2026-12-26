# Send time at the write

## Question

After [batching](receive-batch.md), A1-1k had an RTT of 5.7 ms with replies read
at once: the wait had moved to the send side. How long do requests wait to be
sent, and for what?

## Change

The RTT counts from when the write returned, and `Engine.WriteDelays()` counts
the wait before that. Commit `e02cdc6`.

## Run it

14 runs, about 20 minutes. Prepare the hosts as in the
[runbook](../../bench/load/README.md), then:

```sh
cd bench/load
./experiment.sh send-time --dry-run   # what it will do
./experiment.sh send-time
```

The variants are in [`send-time.conf`](../../bench/load/experiments/send-time.conf).
Results go to `results/<date>-send-time/<variant>/`; compare the `summary.md` of
each.

There is no switch for this change, so the "before" is an older result: the
batch-32 rows of [receive batching](receive-batch.md), given in brackets below.
The profiles are in `prof/<row>/profile/prof/`.

## Expect

Written down afterwards, unlike the other experiments.

- RTT near the wire's in every row, with the backlog as write delay.
- No change in rate or CPU per packet beyond the noise.
- A block profile that names what the senders wait for.

## Results

2026-12-23, `results/2026-12-23-wstamp`, kernel 7.2.6, go1.27.4.
The engine measured was `84c8cfa` plus this change, not yet committed
(`ICMPENGINE_COMMIT=84c8cfa-dirty` in `params.env`), so that exact build cannot
be checked out.

The RTT now counts from when the write of the request returned (a stamp
after `WriteTo`, stored atomically in the pending entry), and the wait from
registration to then is a new histogram, `Engine.WriteDelays()`
(`write_delay` in the summary, `wd_p50_us` and `wd_p99_us` in the CSV).
Registration still starts the timeout, so a request that waits to be written
still counts against it. A reply whose kernel time comes before the stored
write time (on loopback the reply is made inside the `sendto`) is timed from
registration and not counted as a write delay. Batch 32, stamps on, 2 runs
a row (`results/2026-12-23-wstamp`), against the batch-32
runs of [receive batching](receive-batch.md) in brackets:

| row | sent/s | µs CPU/packet | RTT p50 / p99 µs | success % | write delay p50 / p99 µs |
|---|---|---|---|---|---|
| A1-1 | 21,940 (22,025) | 28.12 (28.07) | 30 / 42 (35 / 47) | 100 | 8 / 8 |
| A1-100 | 209,608 (211,504) | 11.12 (11.08) | 109 / 339 (401 / 1,192) | 100 | 512 / 2,048 |
| A1-1k | 169,281 (173,373) | 13.89 (13.66) | 92 / 336 (5,669 / 22,479) | 100 | 8,192 / 32,768 |
| A1-10k | 154,800 (155,449) | 16.11 (16.09) | 79 / 310 (62,390 / 68,682) | 76.3 (76.4) | 65,536 / 131,072 |
| F1 | 55,352 | 21.45 (21.33) | 46 / 306 (151 / 1,794) | 87.5 (87.5) | 96 / 2,048 |
| F1 no mix | 55,340 | 20.82 (20.74) | 48 / 308 (177 / 1,843) | 99.87 (99.89) | 128 / 2,048 |

## Conclusion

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
- **Next:** several sockets per family ([candidate 3](../engine-load.md#optimisation-candidates)). Each has its own
  write lock in Go and in the kernel, so the writes run in parallel.
  Candidate 11 (less under `e.mu`) matters less than the profile before
  batching suggested; `sendmmsg` (6) would cut the cost of each write but
  still one at a time per socket.

Led to: [several sockets per family](sockets.md).

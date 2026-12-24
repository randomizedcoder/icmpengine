# Receive batching

## Question

With [kernel timestamps](kernel-timestamps.md), reading late no longer distorts
the RTT. Does reading many replies per system call make the engine cheaper, and
does it raise the ceiling of about 200k a second?

## Change

`WithReceiveBatch` (default 32): `recvmmsg`, and one hold of the engine's lock
per batch. Commit `e02cdc6`.

## Run it

24 runs, about half an hour. Prepare the hosts as in the
[runbook](../../bench/load/README.md), then:

```sh
cd bench/load
./experiment.sh receive-batch --dry-run   # what it will do
./experiment.sh receive-batch
```

The variants are in [`receive-batch.conf`](../../bench/load/experiments/receive-batch.conf).
Results go to `results/<date>-receive-batch/<variant>/`; compare the `summary.md` of
each.

A repeat will not give the same RTTs as the table below: from `e02cdc6` on the
RTT [counts from the write](send-time.md), so the wait to send, which is most
of A1-1k's and A1-10k's RTT here, shows as write delay instead.

## Expect

- Less CPU per packet with batch 32, most where many replies wait.
- A ceiling above 180k a second in A1.
- Less delay on `e.mu` in F1's mutex profile.

## Results

2026-12-23, `results/2026-12-23-batch`, kernel 7.2.6, go1.27.3.
The engine measured was `84c8cfa` plus this change, not yet committed
(`ICMPENGINE_COMMIT=84c8cfa-dirty` in `params.env`), so that exact build cannot
be checked out.

hp1 without CPU isolation, 8 CPUs; hp2 and hp3 isolated. One build (that of
[kernel timestamps](kernel-timestamps.md) plus `recvmmsg`), batch 32 (the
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

## Conclusion

- **Cheaper per packet.** Batch 32 takes 12–14 % less CPU per packet in F1,
  19 % in A1-100, 24–27 % in A1-1k and A1-10k; A1-1, one reply at a time,
  gains 4 %. The batch-1 rows match the timestamps-on rows of the experiment before.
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
  both sides, then the send-side serialisation ([candidates 3 and 11](../engine-load.md#optimisation-candidates)).

Led to: [send time at the write](send-time.md).

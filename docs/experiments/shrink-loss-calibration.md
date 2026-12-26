# Fewer sockets without losing replies, the calibration

## Question

In [auto-sockets](auto-sockets.md) the engine sometimes tried 1 socket where that was too
few, and the receive buffer overflowed: in two of three runs of H0, 0.17 and 0.30 % of the
pings were lost. The samples of one a second show only that the buffer, 26 MB or about
11,000 replies, went from empty to full in less than a second, 1 to 2 s after the try
began. How fast does it fill? That decides whether an engine that watches the buffer can
go back in time.

## Change

None: engine `59a8d11`. `RXQ=1` is new: `bbcmp rxq` writes the fullest receive queue and
the drops of all ping sockets every 5 ms, from `/proc/net/icmp` and `icmp6`. It has a
real-time priority, as a busy engine would otherwise hold it up.

## Run it

6 runs, about 17 minutes. Prepare the hosts as in the
[runbook](../../bench/load/README.md), then, from the top of the repository:

```sh
nix run .#load -- experiment shrink-loss-calibration
```

And for each run, the times that a buffer was more than a quarter full:

```sh
cd bench/load/results/DATE-shrink-loss-calibration
for d in */H0/*/; do
  ../../bin/bbcmp rises -level 0.25 -from "$(jq .warm_end_unix $d/summary.json)" $d/rxq.csv
done
```

`to_full_ms` is from the last look at a quarter or less to the first look with a drop, so
it is up to 5 ms too long at either end. It is empty if nothing was dropped.

## Expect

Written before the runs. The engine is to watch the buffers after it has gone to fewer
sockets, and go back before one is full. By the fastest time from a quarter full to full:

| time | then |
|---|---|
| 40 ms or more | it looks every 10 ms, and goes back above a quarter |
| 15 to 40 ms | it looks every 5 ms, and goes back above an eighth |
| less than 15 ms | watching cannot prevent the loss; another design is needed |

It is also to try fewer sockets only if no buffer was more than 1/16 full in the calm time
before. The fill with 2 sockets, in the same runs, shows whether that is a sensible limit.

## Results

2026-12-25, engine `59a8d11`, 6 valid runs of 150 s, in
`bench/load/results/2026-12-25-shrink-loss-calibration`. The looks were at most 6.6 ms
apart.

**From a quarter full to the first drop: 60 ms at the least**, up to 220 ms. From an
eighth: 70 ms at the least.

| run | success % | dropped with 1 socket | dropped with 2 sockets | tries of 1 socket, s |
|---|---|---|---|---|
| auto 1 | 99.80 | 30,015 | 0 | 21.2 to 26.3, 86.4 to 87.6 |
| auto 2 | 99.92 | 3,128 | 9,246 | 21.2 to 25.0, 85.2 to 86.2 |
| auto 3 | 99.83 | 25,631 | 0 | 21.1 to 22.1, 82.2 to 86.2 |
| 1 socket | 99.43 to 99.47 | 79,772 to 86,118 | | |

- 4 of the 6 tries lost replies, at least one in each run. The first drop came 0.1 to 1.3 s
  after the try began. In all 6, the buffer was above a quarter within 0.1 to 0.7 s.
- **2 sockets are not always enough either.** Their fullest buffer had a peak of 0.18 to
  0.25 in the median second, and of 0.95 to 1.00 at the most. In run 2 it overflowed twice,
  6 and 54 s after the try had ended. Samples of one a second had shown at most 8 %.
- **1/16 would prevent every try in H0.** Looked at every 250 ms for the 30 s before a
  try, the fullest buffer was above 0.065 whatever the phase of the looks, and 0.36 to 0.50
  in the median phase.

## Conclusion

By the table above: look every 10 ms, go back above a quarter, and try only if no buffer
was more than 1/16 full. These are now fixed.

The loss with 2 sockets has another cause, a load whose pulses the standing queue does not
see, and watching a try does not prevent it.

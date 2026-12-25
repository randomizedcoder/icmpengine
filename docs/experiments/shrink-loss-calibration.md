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

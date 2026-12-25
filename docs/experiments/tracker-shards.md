# The tracker in shards

## Question

With several sockets per family the next limit is the lock of the tracker of
outstanding requests, `e.mu` ([several sockets](sockets.md)): with 4 sockets
the receivers spend 90 % of their time waiting for it, while 29 % of the CPU is
idle. Does one tracker per socket raise the ceiling, and how much of the gain
comes from cheaper work under the lock alone?

## Change

[tracker-sharding.md](../tracker-sharding.md) has the design. Two engines, so
that the shards are not credited with the gains of the cheap fixes:

| build | commit | what |
|---|---|---|
| `cheap` | `f8f67d8` | one tracker and one lock, with the fixes of step 2 that were kept: one lookup, one result channel, a faster address hash |
| `shards` | `a8dc8f9` | one tracker, lock and expirer per socket index |

This was planned with 149 runs, and cut to 50 before any was made.
[Latency and jitter](latency-jitter.md) has since shown what the shards do under
load with delayed replies, so what is left is the rows without delay. The engine
from before step 2 is left out (the microbenchmarks in the design cover it), and
2 and 8 sockets are in [auto-sockets](auto-sockets.md).

## Run it

50 runs, a little over an hour. Prepare the hosts as in the
[runbook](../../bench/load/README.md), then, from the top of the repository:

```sh
nix run .#load -- experiment tracker-shards --dry-run   # what it will do
nix run .#load -- experiment tracker-shards
```

It makes the two builds itself. The variants are in
[`tracker-shards.conf`](../../bench/load/experiments/tracker-shards.conf).
Results go to `results/<date>-tracker-shards/<variant>/`; compare the
`summary.md` of each.

| variants | rows | what for |
|---|---|---|
| `cheap-s1`, `cheap-s4` | A1-100, A1-1k, A5-c1, F1 | one lock, with 1 and 4 sockets |
| `shards-s1`, `shards-s4` | the same | as many shards as sockets |
| `cheap-s4-prof`, `shards-s4-prof` | A1-1k | where the time goes |

A5-c1 is short Pings.

## Expect

Written before the run.

- **Shards work** if with 4 sockets A1-1k sends at least 10 % more than `cheap`,
  and the wait for the lock in the block profile falls by more than half.
- **They do not** if the wait only moves elsewhere (the scheduler, the kernel's
  send path) and the rate stays put.
- The gain is capped at about 40 %: with 4 sockets hp1 was 71 % busy.
- With 1 socket, `shards` is within 2 % of `cheap`.
- No row gets worse by more than 2 %.

# The tracker in shards

## Question

With several sockets per family the next limit is the lock of the tracker of
outstanding requests, `e.mu` ([several sockets](sockets.md)): with 4 sockets
the receivers spend 90 % of their time waiting for it, while 29 % of the CPU is
idle. Does one tracker per socket raise the ceiling, and how much of the gain
comes from cheaper work under the lock alone?

## Change

[tracker-sharding.md](../tracker-sharding.md) has the design. Three engines, so
that the two parts are not credited with each other's gains:

| build | commit | what |
|---|---|---|
| `base` | `d6bfc3f` | one tracker, one lock |
| `cheap` | `f8f67d8` | the same, with the fixes of step 2 that were kept: one lookup, one result channel, a faster address hash |
| `shards` | `a8dc8f9` | one tracker, lock and expirer per socket index |

## Run it

149 runs, a little over 3 hours. Prepare the hosts as in the
[runbook](../../bench/load/README.md), then, from the top of the repository:

```sh
nix run .#load -- experiment tracker-shards --dry-run   # what it will do
nix run .#load -- experiment tracker-shards
```

It makes the three builds itself. The variants are in
[`tracker-shards.conf`](../../bench/load/experiments/tracker-shards.conf).
Results go to `results/<date>-tracker-shards/<variant>/`; compare the
`summary.md` of each.

| variants | rows | what for |
|---|---|---|
| `base-s1`, `base-s4` | A1-1, A1-100, A1-1k, A1-10k, A5-c1, F1 | the engine before, with 1 and 4 sockets |
| `cheap-s1`, `cheap-s4` | the same | what the cheap fixes give alone |
| `shards-s1` … `shards-s8` | the same | 1, 2, 4 and 8 sockets, and as many shards |
| `cheap-s4-prof`, `shards-s1-prof` … `shards-s8-prof` | A1-1k | where the time goes |

A1-1 shows what a nearly idle engine pays, which the sockets experiment did not
measure. A5-c1 is short Pings.

## Expect

Written before the run.

- **Shards work** if with 4 sockets A1-1k sends at least 10 % more than `cheap`,
  the wait for the lock in the block profile falls by more than half, and
  A1-10k's read delay p50 falls below 65 ms.
- **They do not** if the wait only moves elsewhere (the scheduler, the kernel's
  send path) and the rate stays put. Then the shards are dropped, and the cheap
  fixes stand on their own.
- The gain is capped at about 40 %: with 4 sockets hp1 was 71 % busy.
- With 1 socket, `shards` is within 2 % of `cheap`.
- No row gets worse by more than 2 %.
- `cheap` is where A1-1 and A1-100 need a look: one benchmark with few targets
  got 7 % slower in wall time (not in CPU time) with the one result channel.

It decides whether the shards stay, and the default for `WithSockets`.

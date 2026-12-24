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
| `cheap` | CHEAP_COMMIT | the same, with the fixes of step 2 |
| `shards` | SHARDS_COMMIT | one tracker, lock and expirer per socket index |

**Write delays are not quite comparable.** Since step 2b a request's write delay
and timeout count from before its wait for the lock instead of after it. In
`base` that wait is missing from the write delay, so the delay can look worse in
the other two without being so.

## Run it

149 runs, a little over 3 hours. Prepare the hosts as in the
[runbook](../../bench/load/README.md), then:

```sh
cd bench/load
./build.sh                                      # the harness's own build
BUILD=base   ENGINE_REF=d6bfc3f ./build.sh
BUILD=cheap  ENGINE_REF=CHEAP_COMMIT ./build.sh
BUILD=shards ENGINE_REF=SHARDS_COMMIT ./build.sh
./experiment.sh tracker-shards --dry-run        # what it will do
./experiment.sh tracker-shards
```

The variants are in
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

It decides whether the shards stay, and the default for `WithSockets`.

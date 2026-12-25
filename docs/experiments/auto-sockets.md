# Adaptive sockets

## Question

Does an engine that chooses its number of sockets by its load do as well as the
best fixed number for every load? If so, that can be the default.

## Change

`WithAutoSockets(max)`, commit `21705ee`. [adaptive-sockets.md](../adaptive-sockets.md)
has the design. The engine starts with one socket per family. It doubles them when
more than 32 packets a socket wait to be sent, or more than 256 replies a socket to
be read, for half a second. It undoes that when the packet rate has been below half
of the rate at that growth for 10 s, or when the queues have been short for 30 s.

The second reason to shrink is newer than `31eee46`. A first look at S1 on hp1, one
run, showed 2 sockets from the warm-up on, at the light load of 25k a second: that
load sends in bunches, which made a queue by chance, and its rate never fell. The
thresholds and the rules below are as they were.

Every variant uses this one engine, so that only the number of sockets differs.
`ieload` has two new flags. `-auto-sockets` is `AUTO_SOCKETS` in an `OVERRIDE`.
`-burst-pct` makes the load of a new row:

| row | load |
|---|---|
| S1 | 10,000 targets every 40 ms, open loop. Only 10 % of them ping all the time (25k a second); the others join for the middle 30 s of 90 (250k a second) |

The burst is more than one socket can send, and less than four can. `summary.json`
has every change of the number of sockets with its time (`sockets.changes`), and the
CSV has `sockets_min`, `sockets_max`, `sockets_end` and `sockets_changes`.

## Run it

131 runs, about 3 hours. Prepare the hosts as in the
[runbook](../../bench/load/README.md), then, from the top of the repository:

```sh
nix run .#load -- experiment auto-sockets --dry-run   # what it will do
nix run .#load -- experiment auto-sockets
```

It makes the build itself. The variants are in
[`auto-sockets.conf`](../../bench/load/experiments/auto-sockets.conf).

| variants | rows | what for |
|---|---|---|
| `s1`, `s2`, `s4`, `s8` | A1-1, A1-100, A1-1k, A1-10k, A5-c1, F1, H0, H6 | fixed numbers |
| `auto` | the same | adaptive, up to 4 |
| `s1`, `s4`, `auto` | S1 | a load that changes |
| `s4-prof`, `auto-prof` | A1-1k | what the governor and the moves cost |

## Expect

Written before the run, and with it the rules for the default.

- `auto` stays at 1 socket in A1-1 and F1, and grows to 4 in A1-1k, A1-10k and H6,
  in the warm-up.
- H0 (100k a second, open loop) is the open question: it is below the ceiling of one
  socket, but may queue enough to grow.

`WithAutoSockets(4)` becomes the default only if all of these hold. If any fails,
the default stays 1.

| rows | rule |
|---|---|
| A1-1k, A1-10k, H6 | the rate is within 5 % of the best of 1, 2 and 4 sockets |
| A1-1, F1, H0 | at most 5 % more CPU per packet than the cheapest of 1, 2 and 4 sockets |
| S1 | grows within 2 s of the burst, shrinks after it, at most 6 changes |
| all | no lower success rate than with 1 socket |

If a threshold has to change after a first look, all `auto` runs are repeated.

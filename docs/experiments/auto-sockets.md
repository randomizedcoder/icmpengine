# Adaptive sockets

## Question

Which of three ways to choose the number of sockets by the load is the best? And is
it as good as the best fixed number for every load, so that it can be the default?

## Change

`WithAutoSockets(max)`, with one of three policies.
[adaptive-sockets-design.md](../adaptive-sockets-design.md) says where they come from
and why these three; [adaptive-sockets.md](../adaptive-sockets.md) describes the code.

| policy | grows when | shrinks when |
|---|---|---|
| `queue` | the mean queue of a socket is above 32 to send or 256 to read, for half a second | the rate falls below half for 10 s, or a trial after calm |
| `standing` | a queue that does not drain is above 8 to send or 64 to read, for half a second | the same |
| `climb` | a try with twice the sockets reads 5 % more replies a second | a try with half of them loses less than 2 % |

All variants use one engine commit, named in the conf file. The policy is set when
linking (`@build NAME COMMIT POLICY`) and recorded as `POLICY` in `params.env`. A fixed
number of sockets does not use it.

An earlier first look, one run of S1 on hp1 with `31eee46`, showed 2 sockets from the
warm-up on, at a light load of 25k a second. That load sends in bunches, which made a
mean queue by chance. It is why there are three policies now, and why the light part of
S1 and S2 matters. Two rows have a load that changes:

| row | load |
|---|---|
| S1 | 10,000 targets every 40 ms, open loop. Only 10 % of them ping all the time (25k a second); the others join for the middle 30 s of 90 (250k a second) |
| S2 | the same, but the others are off and on every 10 s: on in 10–20, 30–40, 50–60 and 70–80 s |

The burst is more than one socket can send, and less than four can. The period of S2 is
close to the policies' own times (half a second to 30 s), where flapping would show.

`summary.json` has every change of the number of sockets with its time
(`sockets.changes`), and the CSV has `sockets_min`, `sockets_max`, `sockets_end` and
`sockets_changes`.

## Run it

178 runs, about 4.2 hours. Prepare the hosts as in the
[runbook](../../bench/load/README.md), then, from the top of the repository:

```sh
nix run .#load -- experiment auto-sockets --dry-run   # what it will do
nix run .#load -- experiment auto-sockets
```

It makes the builds itself. The variants are in
[`auto-sockets.conf`](../../bench/load/experiments/auto-sockets.conf).

| variants | rows | repeats | runs |
|---|---|---|---|
| `s1`, `s2`, `s4`, `queue`, `standing`, `climb` | A1-1, A1-100, A1-1k, A1-10k, A5-c1, F1, H0, H6 | 3 | 144 |
| `s1`, `s4`, `queue`, `standing`, `climb` | S1, S2 | 3 | 30 |
| `s4-prof`, `queue-prof`, `standing-prof`, `climb-prof` | A1-1k | 1 | 4 |

8 fixed sockets are left out: the [sockets](sockets.md) experiment found little gain
beyond 4.

**Calibration.** Before it, every policy ran once on five rows, to correct a threshold
that is off: [auto-sockets-calibration](auto-sockets-calibration.md). No threshold was
changed, so the engine is `2f2b862`. From here on nothing changes; if something has to,
all runs of that policy are repeated.

**Judging.** The rules below are in code, with a test for each limit
([`judge.go`](../../bench/load/judge.go)). It needs the raw run data, not only the CSV:

```sh
nix run .#load -- build          # an ieload that has the command
nix run .#load -- ieload judge -dir bench/load/results/<date>-auto-sockets
```

It prints the medians, which rules each policy missed, its regret in every row, and the
winner. It asks for 3 valid runs of each row, so an invalid run has to be repeated.
The rules were put in code on 2026-12-24 and 25 while the fixed variants were running,
before the first run of a policy. One point was open and settled then: S1's growth and
shrinking must be seen in each of the 3 runs, not in the median.

## Expect

Written before the run, and with it the rules.

- All three stay at 1 socket in A1-1 and F1, and reach 4 in A1-1k, A1-10k and H6, in
  the warm-up.
- `queue` still grows by chance in the light part of S1, and takes it back.
- `standing` does not, and wins.
- `climb` is slower to grow in H6, whose rate says little below saturation, and changes
  most often in S2.
- H0 (100k a second, open loop) is open: below the ceiling of one socket, but it may
  queue enough to grow.

Every number is the median of the 3 runs; changes of the number of sockets are the
most of the 3. **A policy qualifies** only if all of these hold:

| rows | rule |
|---|---|
| A1-1k, A1-10k, H6 | the rate is within 5 % of the best of 1, 2 and 4 sockets |
| A1-1, F1, H0 | at most 5 % more CPU per packet than the cheapest of 1, 2 and 4 sockets |
| S1 | grows within 2 s of the burst, shrinks after it, at most 6 changes |
| S2 | at most 18 changes, 2 for each start and end of a burst and 2 more |
| all | the success rate is at most 0.1 points below that with 1 socket |

**The winner** is the qualifying one with the smallest regret in its worst row. Regret
is how many percent it misses the best fixed number by: in rate for A1-1, A1-100,
A1-1k, A1-10k, A5-c1 and H6, in CPU per packet for F1 and H0. Within 1 point of each
other the simpler wins: `queue`, then `standing`, then `climb`. S1 and S2 have no best
fixed number, so they only qualify.

`WithAutoSockets(4)` with the winner then becomes the default, and the losers are
removed. If none qualifies, the default stays 1.

## Results

Not run yet.

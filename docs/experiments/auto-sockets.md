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

2026-12-24 and 25, engine `2f2b862`, raw data in
`bench/load/results/2026-12-24-auto-sockets` (Git has its CSV files and summaries). All
178 runs ended. Four were not valid, because hp2 had answered 23 to 114 echo requests
fewer than it received: `queue` S2 2, `standing` A1-1k 3, H0 2 and S1 2. They were
repeated with the same builds and replaced, whatever the new numbers were; their
values are close to those of the runs they replace. The tables are the output of
`ieload judge`. A second program, written apart from it, gives the same numbers and the
same winner.

Medians of 3 runs, requests a second:

| row | 1 | 2 | 4 | `queue` | `standing` | `climb` |
|---|---|---|---|---|---|---|
| A1-1 | 22,159 | 22,152 | 22,147 | 22,042 | 22,091 | 22,111 |
| A1-100 | 228,114 | 396,839 | 524,077 | 395,412 | 525,312 | 520,554 |
| A1-1k | 189,070 | 342,790 | 563,013 | 564,203 | 565,733 | 555,160 |
| A1-10k | 170,364 | 321,200 | 421,154 | 421,355 | 422,002 | 419,445 |
| A5-c1 | 153,813 | 311,872 | 380,456 | 150,591 | 313,424 | 375,253 |
| H6 | 145,737 | 241,907 | 291,693 | 291,827 | 291,682 | 288,899 |

CPU per packet in µs, and success in percent, where the load is fixed. In F1 one target
in eight does not answer, so 87.50 is all of them.

| row | 1 | 2 | 4 | `queue` | `standing` | `climb` |
|---|---|---|---|---|---|---|
| F1 | 19.36, 87.50 | 20.21, 87.50 | 20.14, 87.50 | 19.53, 87.50 | 20.10, 87.50 | 19.51, 87.50 |
| H0 | 24.10, 99.46 | 22.94, 100 | 22.43, 100 | 22.60, 100 | 23.29, 99.83 | 23.85, 99.61 |
| S1 | 17.95, 94.25 | | 18.12, 100 | 18.42, 100 | 18.64, 99.93 | 18.93, 99.78 |
| S2 | 17.92, 91.69 | | 18.13, 100 | 18.21, 100 | 18.49, 99.95 | 18.65, 99.43 |

Most changes of the number of sockets in a run:

| policy | A1-1 | A1-100 | A1-1k | A1-10k | A5-c1 | F1 | H0 | H6 | S1 (limit 6) | S2 (limit 18) |
|---|---|---|---|---|---|---|---|---|---|---|
| `queue` | 0 | 1 | 2 | 2 | 0 | 1 | 2 | 2 | 3 | 2 |
| `standing` | 0 | 2 | 2 | 2 | 1 | 3 | 3 | 2 | 4 | 5 |
| `climb` | 0 | 6 | 6 | 6 | 6 | 4 | 15 | 6 | **9** | 18 |

Regret in percent; negative is better than the best fixed number, by noise:

| policy | A1-1 | A1-100 | A1-1k | A1-10k | A5-c1 | F1 | H0 | H6 | worst |
|---|---|---|---|---|---|---|---|---|---|
| `queue` | 0.5 | 24.6 | -0.2 | 0.0 | **60.4** | 0.9 | 0.8 | 0.0 | 60.4 |
| `standing` | 0.3 | -0.2 | -0.5 | -0.2 | **17.6** | 3.8 | 3.8 | 0.0 | 17.6 |
| `climb` | 0.2 | 0.7 | 1.4 | 0.4 | 1.4 | 0.7 | **6.3** | 1.0 | 6.3 |

| policy | qualifies | missed |
|---|---|---|
| `queue` | yes | |
| `standing` | yes, **the winner** | |
| `climb` | no | H0: CPU per packet 6.3 % above the cheapest, limit 5; S1: 9 changes, limit 6 |

In the profiles of A1-1k, counting the waits, sampling and deciding take 0.3 to 0.4 % of
the engine's CPU time, with 4 fixed sockets too, as the counting is always on.

**Against what was expected**

- *All stay at 1 socket in F1:* wrong. Each used 2 at times. It costs `standing` 3.8 %
  CPU and a median RTT of 75 µs instead of 59, and gains nothing.
- *`queue` grows by chance in the light part of S1 and takes it back:* half right. It
  grew to 2 in the warm-up, and did not go back below 2 in the 90 s.
- *`standing` does not, and wins:* right. It stayed at 1 until the burst of S1, and was
  at 1 again 14 to 19 s after it.
- *`climb` changes most often in S2:* right, at the limit of 18.
- *H0 was open:* 4 sockets are the cheapest there, and 1 the dearest and lossy.

## Conclusion

`WithAutoSockets(4)` with `standing` becomes the default, by the rules above. It is not
the best number for every load. What to know about it:

- **A5-c1 stays at 2 sockets, 17.6 % below 4.** With 2 sockets the queues are below the
  limits, though 4 would send more. That is the blind spot of looking at queues; it is
  still twice the rate of the former default, 1 socket.
- **Trying fewer sockets can lose replies.** In H0 `standing` tried 1 socket for 1 to
  9 s, and in two of the three runs its receive buffer overflowed: 10,100 and 17,836 of
  6 million. With 1 fixed socket that was 7,319 to 34,018. The tries get rarer, up to
  every 16 minutes.
- **S1's rule was mild.** It asks for growth within 2 s, which was the step to 2 sockets,
  0.6 s after the burst began. The step to 4 came after 4 to 8 s, and 0.07 % of the
  pings of the run were lost.
- **Two rows are not far from the limit:** 3.8 % more CPU in F1 and H0, where 5 is allowed.

`climb` has by far the smallest regret, as it is the only one that measures the gain. Its
tries are what rules it out. Growing by the standing queue and then climbing once
might have both advantages; that has not been tried, and needs a plan of its own.

The policies that lost are removed after this experiment. Commit `2f2b862`, which the
conf file names, has all three, so the experiment can still be repeated.

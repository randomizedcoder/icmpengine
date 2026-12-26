# Scaling up and down, in cycles

## Question

Does the engine go up to 4 sockets with each burst and back to 1 after it, each time, with
no reply lost? And does the fix below bring it down in time?

## Change

`91109d7` against `0d581f9`, which grows when a receive buffer fills.

A growth is undone when the packet rate stays below half of what it was at that growth for
10 s. Growth by fill comes within 0.1 s of a burst, before a sample has seen the burst, so it
recorded the rate from *before* it. The light load is never below half of that, and only the
trial after 30 s of calm led down. In [grow-by-fill](grow-by-fill.md) the engine was still at
2 sockets 30 s after the burst of S1.

Now such a growth takes the rate of the second sample after it, the first whole one, if that
is higher. Growth by the standing queue is unchanged: it waits for 2 samples already.

`02e2db4`, from before growth by fill, is the reference for the way down.

## The load

Row S3: 10,000 targets, 12 packets a Ping, one every 40 ms. 10 % of the targets ping all the
time, 25,000 packets a second. In a burst all do, 250,000 a second, which is more than one
socket can send. A *cycle* is a burst and the light load after it; the first burst starts
with the measured time.

| variant | burst / light load | cycles | engines | runs each |
|---|---|---|---|---|
| `quick-base`, `quick-grow`, `quick-fix` | 60 / 60 s | 3 | `02e2db4`, `0d581f9`, `91109d7` | 3 |
| `quick46`: half IPv4, half IPv6 | 60 / 60 s | 3 | `91109d7` | 1 |
| `flapping` | 10 / 10 s | 30 | `91109d7` | 3 |
| `long` | 300 / 300 s | 6 | `91109d7` | 1 |
| `bursts`: S1 and S2 | as they are | | `91109d7` | 3 |
| `h0`: H0 for 150 s | none | | `91109d7` | 3 |

[scale-cycles-soak](scale-cycles-soak.md) does the same for 4 hours.

## Run it

23 runs, about 3 hours. Prepare the hosts as in the
[runbook](../../bench/load/README.md), then, from the top of the repository:

```sh
nix run .#load -- experiment scale-cycles --dry-run   # what it will do
nix run .#load -- experiment scale-cycles
```

The rules, applied to each run; `ieload cycles` prints a CSV line for each cycle, and exits
with 1 if a run breaks a rule:

```sh
cd bench/load/results/DATE-scale-cycles
../../bin/ieload cycles {quick-*,quick46,flapping,long}/S3/*/
../../bin/bbcmp tries h0/H0/*/
```

Any other cycle, without a conf:

```sh
OVERRIDE="BUILD=fix AUTO_SOCKETS=4 BURST_ON_S=30 BURST_OFF_S=45 CYCLES=10" \
  ROWS=S3 RUNS=1 nix run .#load -- pass
```

Before the experiment, one run of `quick-fix` in another directory checks the harness. It
counts for no rule.

## Expect

Written before the runs. The fix is good if all of these hold in each run of `91109d7`; runs
that are not valid are repeated. If a rule fails, that is reported, and no limit is changed
to fit.

| what | rule |
|---|---|
| up | 2 or more sockets within 2 s of the start of each burst, 4 within 5 s |
| down | 1 socket within 25 s of the end of each burst, where the light load lasts at least 25 s |
| changes in a cycle | at most 4, and 2 more for each trial that fits into the burst, after 30, 90 and 210 s: 6 in `quick`, 10 in `long`, 4 in `flapping` |
| replies | success at least 99.99 % in the run, and 99.9 % in each cycle |
| `flapping`, which has 25 cycles or more | the rules for drift and leaks of the [soak](scale-cycles-soak.md) |
| S1 | back to 1 socket after the burst, at most 6 changes |
| S2 | at most 18 changes |
| H0 | no reply dropped after the warm-up, 4 sockets at the end |

`quick-grow` must show the fault: it misses the rule for down. Else the runs prove nothing
about the fix. `quick-base` has no rule; it should be down in time but lose replies on the
way up, as it did in S1.

The rule most at risk is that for changes in `flapping`: the light load of 10 s is about as
long as the wait for a step down, so the engine may be anywhere between 1 and 4 when the next
burst comes.

## Results

2026-12-25, 23 valid runs in `bench/load/results/2026-12-25-scale-cycles`. Two more were not
valid and were repeated, `quick-fix` 2 and S1 3: a responder answered 201 and 196 fewer
requests than it received. hp1 has kernel 7.2.6; Go 1.27.5; harness `ea93464`.

The rules, for the runs of `91109d7`:

| what | result | holds |
|---|---|---|
| 2 or more sockets within 2 s | at most 0.75 s, in each burst | yes |
| 4 sockets within 5 s | at most 3.1 s with IPv4; `quick46` took 39 and 15 s in 2 of 3 cycles | **no** |
| 1 socket within 25 s | 20.1 to 20.5 s, in each of 18 cycles | yes |
| changes in a cycle | 4; in `flapping` at most 2 | yes |
| success of the run, 99.99 % | `quick-fix` **99.941, 99.978 and 99.965 %**; all others hold, `long` with 99.993 % | **no** |
| success of each cycle, 99.9 % | `flapping`, first cycle: **99.838, 99.859 and 99.727 %**; all others hold | **no** |
| `flapping`: drift and leaks | none | yes |
| S1 | 1 socket at the end, 4 changes, 2 to 4 pings lost | yes |
| S2 | 4 changes, no ping lost | yes |
| H0 | no reply dropped, 4 sockets at the end | yes |

`quick-grow` missed the rule for down, but only in 1 of its 9 cycles. The pilot had
`quick-fix` at 99.990 %, just below the rule.

- **The way down works.** The fault needs a growth by a full buffer, which comes within
  0.2 s of the burst. In `quick` and `long` that happened in 6 of 33 cycles, and in the
  others the standing queue decided, after 0.5 to 0.8 s:

  | growth within 0.2 s | cycles | back at 1 socket after |
  |---|---|---|
  | `02e2db4`, `0d581f9` | 3 | 40.1 to 40.2 s |
  | `91109d7` | 3, and 2 in `quick46` | 20.2 to 20.3 s |

  With `91109d7` S1 is also back after 20.4 to 20.5 s, in 3 of 3 runs.
- **The old engine had the fault too.** `02e2db4` does not open sockets for a full buffer, but
  it goes back to open ones for it, and took the rate from before the burst there as well. So
  it was not down in time in 2 cycles, unlike expected.
- **Pings are lost while there is 1 socket.** About 99 % of the losses are in the first 2 s of
  a burst. A growth within 0.2 s lost 5 to 101 pings in `quick` and `long`, and one by the standing queue 4,900 to
  12,500. No socket dropped a reply: the pings time out, after 100 ms, waiting to be sent. The
  standing queue has to last for 2 samples of 250 ms, and until then nothing helps if no buffer
  fills.
- **The three engines lose alike,** 99.95 to 99.99 % for `02e2db4` and 99.95 to 99.96 % for
  `0d581f9`. What decides is how many bursts happen to fill a buffer. Why some do and others do
  not was not examined.
- **`long` holds its rule only because it is long.** It lost as many pings in each burst as
  `quick`, among five times as many.
- **`quick46` lost nothing.** The number is per family, so 2 means 2 for IPv4 and 2 for IPv6.
  That was enough for this load, and there was no pressure to grow. The rule for 4 sockets did
  not allow for that; it stays as it was written, and failed.
- **`flapping` was the easiest,** not the hardest: the engine stays at 2 to 4 sockets through
  the light load, and only the first burst meets 1 socket.

## Conclusion

The engine goes up with each burst and is back at 1 socket 20 s after it: `91109d7` fixes the
fault and stays. But the rule for replies failed. A burst that meets 1 socket can lose 2 to
5 % of the pings of its first second, before the engine grows. That was so before both changes.

So the [soak](scale-cycles-soak.md) was not run. The next step is a faster growth from 1
socket, by the packets that wait to be sent. One sample instead of two would not do: 250 ms is
already longer than a timeout of 100 ms.

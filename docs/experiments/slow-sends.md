# Growing when sends are slow

## Question

A burst that meets 1 socket and fills no receive buffer loses 2 to 5 % of the pings of its
first second ([scale-cycles](scale-cycles.md)). Does the engine now grow soon enough to keep
them, and does that cost anything in other loads?

## Change

`904b718` against `91109d7`. A Ping whose packet waited more than 40 ms to be sent wakes the
governor, which then looks every 10 ms. After 3 looks in a row that each found such a packet
it doubles the sockets. Before, only the standing queue helped, after 2 samples of 250 ms.
Both numbers are from the [calibration](slow-sends-calibration.md). How it works is in
[adaptive-sockets](../adaptive-sockets.md).

## Run it

50 runs, in turns, about 3.75 hours. Prepare the hosts as in the
[runbook](../../bench/load/README.md), then, from the top of the repository:

```sh
nix run .#load -- experiment slow-sends --dry-run   # what it will do
nix run .#load -- experiment slow-sends
```

| variant | engines | runs each |
|---|---|---|
| `quick`: S3, 3 cycles of 60 / 60 s | `91109d7`; `904b718` | 3; 6 |
| `quick46`: the same, half IPv4 and half IPv6 | `904b718` | 1 |
| `flapping`: 30 cycles of 10 / 10 s | `904b718` | 3 |
| `long`: 6 cycles of 300 / 300 s | `904b718` | 1 |
| `bursts`: S1, S2 | `904b718` | 3 |
| `h0`: H0 for 150 s | both | 3 |
| `steady`: F1, H2-40, A1-1k, A1-1 | both | 3 |

The rules for cycles, and what was dropped in H0:

```sh
cd bench/load/results/DATE-slow-sends
../../bin/ieload cycles -up 250ms {quick-*,flapping,long}/S3/*/
../../bin/ieload cycles -up 250ms -full 0 quick46/S3/*/
../../bin/bbcmp tries h0-*/H0/*/
```

The other rows are in the `summary.md` and `results.csv` of each variant.

## Expect

Written before the runs. The change is good if all of these hold in each run of `904b718`;
runs that are not valid are repeated. Differences are between means. If a rule fails, that is
reported, and no limit is changed to fit.

| what | rule |
|---|---|
| `quick`, `91109d7` | shows the fault: misses the rule for replies in at least 2 of 3 runs. Else the runs prove nothing |
| replies | success at least 99.99 % in the run, and 99.9 % in each cycle |
| up | 2 or more sockets within 0.25 s of the start of each burst, 4 within 5 s |
| down | 1 socket within 25 s of the end of each burst, where the light load lasts that long |
| changes in a cycle | at most 6 in `quick` and `quick46`, 10 in `long`, 4 in `flapping` |
| `flapping` | the rules for drift and leaks of the [soak](scale-cycles-soak.md) |
| S1 | back to 1 socket after the burst, at most 6 changes |
| S2 | at most 18 changes |
| H0 | no reply dropped after the warm-up, 4 sockets at the end |
| H0, F1, H2-40 | CPU per packet at most 2 % above `91109d7` |
| A1-1k, A1-1 | rate at most 2 % below `91109d7` |

`quick46` has no rule for 4 sockets. It failed that one in [scale-cycles](scale-cycles.md),
but the number is per family, and 2 for each lost nothing. All other rules are as strict as
there, or stricter.

**Changed after 50 runs, with their results known:** when a run is valid. Until then a
responder had to answer every request. `flapping` 2 (2 unanswered of 83 million) and `long` 1
(170 of 495 million) were not valid by that. hp2's kernel had counted a failed send
(`OutErrors`) for each, in 3 short events. At that rate a run of 4 hours would hardly ever be
valid. Now up to 0.001 % may be unanswered, if failed sends explain all of them. They count as
lost pings, so this cannot make the engine look better. No rule for the engine was changed.

The rule most at risk is that for replies. The calibration saw a burst after 0.08 s at the
latest, and the timeout is 0.1 s. What waits by then still has to be sent.

## Results

2026-12-25, hp1 to hp3. All 50 runs are valid, and every rule holds.

| what | `91109d7` | `904b718` | holds |
|---|---|---|---|
| replies, `quick` run | 99.943 to 99.990 % | 99.9993 to 100 % | yes |
| pings lost in a `quick` run of 49.5 million | 4,799; 21,951; 28,304 | 25 to 305 | |
| replies, all other runs of cycles | | 99.9999 % or more | yes |
| the worst cycle | 99.930 % | 99.999 % | yes |
| 2 sockets after | 0.07 to 0.72 s | 0.05 to 0.08 s | yes |
| 4 sockets after | 0.53 to 2.64 s | 0.36 to 0.57 s | yes |
| 1 socket after | 20.1 to 20.4 s | 20.0 to 20.4 s | yes |
| changes in a cycle: `quick`, `long`; `flapping` | 4 | 4; 0 to 2 | yes |
| `flapping`: drift and leaks | | none in 3 runs of 30 cycles | yes |
| S1; S2 | | back at 1, 4 changes; 4 changes | yes |
| H0: dropped after the warm-up, sockets at the end | 0, 4 | 0, 4 | yes |
| CPU per packet: H0 | 23.34 µs | 23.25 µs, -0.4 % | yes |
| F1 | 20.28 µs | 20.32 µs, +0.2 % | yes |
| H2-40 | 28.83 µs | 28.69 µs, -0.5 % | yes |
| rate: A1-1k | 559,981 a second | 556,733 a second, -0.6 % | yes |
| A1-1 | 22,170 a second | 22,152 a second, -0.1 % | yes |

- **The runs prove something, but only just.** `91109d7` had to miss the rule for replies in 2
  of 3 `quick` runs, and missed it in 2. In the third, 2 of the 3 bursts filled a receive
  buffer, so it grew after 0.08 s.
- **Two runs were repeated**, `flapping` 2 and `long` 1. The repeats answered every request,
  so they are valid by the rule from before the change above too: the result does not depend
  on it. The first ones pass as well when judged by the new rule, with at least 99.9998 % in
  each cycle.
- **`quick46`** had 2 sockets after 0.06 to 0.07 s and lost no ping. It had 4 after 5.9 to
  7.4 s, for which it has no rule.

## Conclusion

The change stays. The engine has 2 sockets within 0.08 s of a burst, before the timeout of the
lab, and a burst loses a handful of pings, not thousands. It costs nothing that these rows can
show. The [run of 4 hours](scale-cycles-soak.md) can follow.

What it does not show: a timeout much shorter than 0.1 s. Until the engine has grown, packets
wait 40 ms or more.

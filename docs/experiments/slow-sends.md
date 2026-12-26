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

# Growing before a receive buffer overflows

## Question

With 2 sockets the engine can lose replies in H0, whose pulses the standing queue does not
see ([shrink-loss](shrink-loss.md)). Does it still, now that it grows when a buffer fills?
And does that cost anything elsewhere?

## Change

`0d581f9` against `02e2db4`:

- If a receive buffer in use is more than a quarter full with at least 1 MiB in it, or has
  dropped anything, the engine doubles its sockets at once. The maximum, 2 active addresses
  per socket and the minute's wait after a socket failed to open still hold.
- The next growth by fill waits until a look has seen all buffers at a quarter or less
  without drops, or for 1 s, so that one pulse makes it grow once.
- It looks every 10 ms while 2 or more sockets are in use but fewer than the maximum, and as
  before in the 10 s after a step down. Otherwise it looks with each sample, now with 1
  socket too.

The limits are from the [calibration](grow-by-fill-calibration.md).

## Run it

55 runs, in turns, about 2 hours. Prepare the hosts as in the
[runbook](../../bench/load/README.md), then, from the top of the repository:

```sh
nix run .#load -- experiment grow-by-fill --dry-run   # what it will do
nix run .#load -- experiment grow-by-fill
```

What was dropped, in tries and at other times, and when a buffer was above a quarter:

```sh
cd bench/load/results/DATE-grow-by-fill
../../bin/bbcmp tries {base,grow}-h0/H0/*/
for d in {base,grow}-h0/H0/*/; do
  ../../bin/bbcmp rises -level 0.25 -from "$(jq .warm_end_unix $d/summary.json)" $d/rxq.csv
done
```

`governor.log` of the `grow-log` run has the fill that the engine saw when it grew, to
compare with `rxq.csv` at that time. That run counts for no rule.

## Expect

Written before the runs, and fixed before the engine was changed. The change is good if all
of these hold; runs that are not valid are repeated. Differences are between medians. If a
rule fails, that is reported, and no limit is changed to fit.

| row | rule |
|---|---|
| H0, `base` | shows the fault: replies dropped after the warm-up in at least 2 of 6 runs. Else H0 proves nothing |
| H0, `grow` | no reply dropped after the warm-up, and 4 sockets at the end, in each run |
| H0, F1, H2-40 | CPU per packet of `grow` at most 2 % above `base` |
| A1-1k, A1-1 | rate of `grow` at most 2 % below `base` |
| S1 | `grow` is back to 1 socket after the burst, at most 6 changes, in each run |
| S2 | at most 18 changes, in each run |
| F1 with a buffer of 212,992 bytes | success of `grow` not below `base`, to 0.01 points; CPU per packet at most 5 % above |

The median RTT is reported without a rule. In H0 it should rise, from about 37 to 41 µs, as
it did with 4 fixed sockets. The engine should also grow to 4 in H2-40, and in F1 with the
small buffer, there by the drops.

The rule most at risk is that for H0: a pulse can still overflow 2 sockets if the
engine sees it too late, and nothing prevents one from doing so before 2 have become 4.

## Results

2026-12-25, 55 valid runs, none repeated, in `bench/load/results/2026-12-25-grow-by-fill`.
hp1 has kernel 7.2.6; Go 1.27.5; harness `452cc87`.

| row | rule | result | holds |
|---|---|---|---|
| H0, `base` | drops in at least 2 of 6 runs | in 5 of 6, 2,475 to 12,034 replies | yes |
| H0, `grow` | no drop, 4 sockets at the end | none in any of 6, 4 in each | yes |
| H0 | CPU at most 2 % above | 23.73 to 23.11 µs, -2.6 % | yes |
| F1 | the same | 20.15 to 20.11 µs, -0.2 % | yes |
| H2-40 | the same | 27.74 to 28.51 µs, +2.8 % | **no** |
| A1-1k | rate at most 2 % below | 563,989 to 562,056 a second, -0.3 % | yes |
| A1-1 | the same | 22,135 to 22,140 a second | yes |
| S1 | 1 socket at the end, at most 6 changes | **2 at the end in each of 3 runs**, 3 changes | **no** |
| S2 | at most 18 changes | 2 | yes |
| F1, small buffer | success not below | 87.494 to 87.494 % | yes |
| | CPU at most 5 % above | 19.91 to 19.77 µs, -0.7 % | yes |

- **S1 does not come down.** `base` went from 4 to 2 sockets 10 s after the burst and to 1
  after 20 s. `grow` went to 2 after 10 s and stayed there. A growth is undone when the rate
  falls below half of what it was at that growth. This one comes 0.1 s into the burst, before
  a sample has seen it, and records the rate of the light load. Then only the trial after 30 s
  of calm is left, and the run ends before it.
- **On the way up it gains.** In S1 it has 2 sockets 0.1 s into the burst, not 0.6 s, and 4
  after 0.5 to 0.6 s, not 3.6 to 10.4 s. Success rises from 99.90–99.94 % to 99.9998 % or
  more, and in S2 from 99.94 to 100 %.
- **H2-40 costs more,** as it now runs on 4 sockets from the start, where `base` stays at 2 in
  2 of 3 runs. The runs do not overlap: 27.74 to 27.92 µs against 28.46 to 28.74. More
  sockets also cost CPU at 50,000 a second when their number is fixed. One of the `base` runs
  dropped 2,845 replies, and none of `grow` did.
- **H0 with 4 sockets** had its fullest buffer at 41 to 71 %; with 2 it was full in 5 of 6 runs
  and at 97 % in the other. `grow` tried 2 sockets 5 times, in 4 of the 6 runs, and went back
  after 60 ms to 1.8 s, at 28 to 36 %, without a drop. The median RTT rose from 37 to 41 µs, as
  expected.
- **The engine sees what the kernel does.** When it went back in `grow-log`, it read 27.12 %
  and 7,110,144 bytes; `rxq.csv` has 7,103,232 at that time.
- **The small buffer** grows by its drops to 4 sockets, as expected, 14 to 25 s into the
  measured time. Replies are still lost, 99 to 304 in a run, against 158 to 846.

## Conclusion

Pulses no longer overflow the sockets in H0, and bursts lose almost nothing. The change stays,
but two rules failed:

- **After a burst it keeps 2 sockets for too long.** That is a fault, fixed in `91109d7`:
  such a growth takes its rate from the first whole sample after it.
  [scale-cycles](scale-cycles.md) tests it.
- **H2-40 costs 2.8 % more CPU per packet,** above the limit of 2 %. That is the price of 4
  sockets where 2 nearly suffice, and the loss that 2 can have there is gone. Nothing was
  changed for it.

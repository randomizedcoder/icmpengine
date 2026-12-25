# Growing before a receive buffer overflows, the calibration

## Question

2 sockets can overflow in H0 without a try of fewer sockets
([shrink-loss](shrink-loss.md)): the replies come in pulses that the standing queue does not
see, so the engine does not grow. It is to grow when a buffer fills as well. Do 4 sockets
hold those pulses? And would such a rule make the engine grow where nothing is lost?

The rule: a buffer in use is more than a quarter full with at least 1 MiB in it, or has
dropped anything.

## What earlier runs say

From the samples every 5 ms (`rxq.csv`) of the 18 runs of H0 with adaptive sockets in
[the last calibration](shrink-loss-calibration.md) and [its experiment](shrink-loss.md):

- 2 sockets overflowed in 11 of them, 63 to 9,246 replies in a run, the first time 23 to 152 s
  after the engine had grown to 2.
- In all 11, a look every 10 ms sees a buffer above a quarter before that, whatever the
  phase of the looks. A look every 250 ms can miss it in 2 of them, for 24 and 48 % of the
  phases.
- In the pulse that overflows, it takes at least 70 ms from a quarter full to the first drop.

In [auto-sockets](auto-sockets.md) and its calibration, H0 with 4 sockets dropped nothing in
any run, and took less CPU than 2: 22.4 against 23.0 µs a packet. But those runs measured
60 s, and 2 fixed sockets dropped nothing there either.

## Change

None: engine `02e2db4`.

## Run it

9 runs, about 20 minutes. Prepare the hosts as in the
[runbook](../../bench/load/README.md), then, from the top of the repository:

```sh
nix run .#load -- experiment grow-by-fill-calibration
```

For each run, the times that a buffer was more than a quarter full, and the drops:

```sh
cd bench/load/results/DATE-grow-by-fill-calibration
for d in */*/*/; do
  ../../bin/bbcmp rises -level 0.25 -from "$(jq .warm_end_unix $d/summary.json)" $d/rxq.csv
done
```

With the small buffer, give `rises` its size: `-size 212992`.

## Expect

Written before the runs.

| result | then |
|---|---|
| 4 sockets drop nothing in H0 | the rule as above; in the experiment H0 must not drop a reply |
| they drop in 1 of 3 runs | the same, but H0 may drop a tenth of what `02e2db4` drops |
| they drop in 2 or 3 runs | more sockets are not the answer; another design is needed |
| a buffer above a quarter, or a drop, in the light phases of S1 | the rule would keep a light load at too many sockets; another design is needed |

The runs of F1 with the buffer of 212,992 bytes, and of F1 and H2-40, only show what to
expect: where the rule would have made the engine grow.

## Results

2026-12-25, engine `02e2db4`, 9 valid runs in
`bench/load/results/2026-12-25-grow-by-fill-calibration`. One more run, of H0, was not valid
and was repeated: hp2 had answered 19 fewer requests than it received. It had no drops
either.

| row | sockets | above a quarter, times | fullest | dropped, in the measured time |
|---|---|---|---|---|
| H0 | 4 | 0 to 13 | 24 to 42 % | 0 in all 3 runs, of 15 million each |
| F1, small buffer | 2 | 66 to 117 | 81 to 100 % | 407 to 646, at 16 to 31 moments |
| F1 | 1 to 2 | 0 | 1.3 % | 0 |
| S1 | 1 to 4 | 7, all in the burst | 85 % in the burst, 7 % before it, 1 % after | 0 |
| H2-40 | 2 | 15 | 53 %; 100 % in the warm-up | 0 |

H0 with 4 sockets took 22.5 to 22.9 µs a packet, and its median RTT was 41 to 42 µs.

- **4 sockets hold the pulses of H0**, though not with much room: the fullest buffer was at
  42 %.
- **The light phases of S1 stay below the limit.** The rule would grow in the burst only,
  where the engine grows anyway.
- H2-40 would grow to 4. Its buffer was full in the warm-up, so that is no false alarm.
- F1 with the small buffer would grow to 4 within seconds, by the drops. A quarter of that
  buffer was passed 66 to 117 times in a minute, mostly without a drop, so the limit of
  1 MiB matters there.

## Conclusion

The rule stays as it is, and the experiment uses the first line of the table under Expect.
Fixed now, before the engine is changed:

- Grow above a quarter full with at least 1 MiB, or on a drop. The next growth by fill waits
  until a look has seen all buffers at a quarter or less without drops, or for 1 s.
- Look every 10 ms while 2 or more sockets are in use but fewer than the maximum, and in the
  10 s after a step down; otherwise with each sample.
- The new engine is good if, against `02e2db4`:

| row | rule |
|---|---|
| H0, 6 runs each | `02e2db4` drops replies in at least 2 runs, else H0 proves nothing. The new one drops none after the warm-up in any run, and has 4 sockets at the end of each |
| H0, F1, H2-40 | CPU per packet at most 2 % above |
| A1-1k, A1-1 | rate at most 2 % below |
| S1 | back to 1 socket after the burst, at most 6 changes, in each run |
| S2 | at most 18 changes, in each run |
| F1, small buffer | success not below, to 0.01 points; CPU per packet at most 5 % above |

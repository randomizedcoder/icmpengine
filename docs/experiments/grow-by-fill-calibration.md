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

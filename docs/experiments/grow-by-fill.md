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

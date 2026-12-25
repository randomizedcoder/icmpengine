# Fewer sockets without losing replies

## Question

In [auto-sockets](auto-sockets.md) the engine sometimes tried 1 socket where that was too
few, and lost replies. Does it still, now that it watches its receive buffers? And does
that cost anything elsewhere?

## Change

`02e2db4` against `59a8d11`:

- For 10 s after a step down the engine looks at the fill of its receive buffers every
  10 ms, and later with each sample, every 250 ms. If one is more than a quarter full or
  has dropped anything, it goes back at once, and waits twice as long for the next try.
- It does not try fewer sockets if a buffer was more than 1/16 full in the calm time.

The limits are from the [calibration](shrink-loss-calibration.md). That also showed that
the second rule prevents every try in H0, so H0 would say nothing about the first. A third
build, `db24d61`, therefore has the first rule only. It is for this experiment, and the
commit after it takes the change back.

## Run it

45 runs, in turns, about 100 minutes. Prepare the hosts as in the
[runbook](../../bench/load/README.md), then, from the top of the repository:

```sh
nix run .#load -- experiment shrink-loss --dry-run   # what it will do
nix run .#load -- experiment shrink-loss
```

What was dropped in each try, in the 10 s after it, and at other times:

```sh
cd bench/load/results/DATE-shrink-loss
../../bin/bbcmp tries {base,fix,nocheck}-h0/H0/*/
```

`governor.log` of the `nocheck-h0` runs has the fill that the engine saw when it went back,
to compare with `rxq.csv` at that time.

## Expect

Written before the runs. The fix is good if all of these hold; runs that are not valid are
repeated. Differences are between medians.

| row | rule |
|---|---|
| H0, `base` | shows the fault: replies dropped in or within 10 s after a try in at least 2 of 6 runs. Else H0 proves nothing |
| H0, `fix` and `nocheck` | no reply dropped in a try or within 10 s after it, in any run |
| H0, `nocheck` | at least one try in each run |
| H0, F1 | CPU per packet of `fix` at most 2 % above `base` |
| A1-1k | rate of `fix` at most 2 % below `base` |
| S1 | `fix` is back to 1 socket after the burst, at most 6 changes, in each run |
| S2 | at most 18 changes, in each run |
| F1 with a buffer of 212,992 bytes | success of `fix` not below `base`, to 0.01 points; CPU per packet at most 5 % above |

**Two rules for H0 were changed after the calibration, before any of these runs.** They
were: no reply dropped after the warm-up at all, and at least 6 tries among the 6 runs of
`fix`. But 2 sockets sometimes overflow in H0 without a try, which this change does not
address, and with the second rule of the engine there will be no tries. Drops at other
times are reported here, as a fault of their own.

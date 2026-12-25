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

## Results

2026-12-25, 45 valid runs, none repeated, in `bench/load/results/2026-12-25-shrink-loss`.
hp1 has kernel 7.2.6; Go 1.27.5; harness `452cc87`.

| row | rule | result | holds |
|---|---|---|---|
| H0, `base` | drops with a try in at least 2 of 6 runs | in 6 of 6, 3,681 to 25,307 replies | yes |
| H0, `fix` | none with a try | none, but there was no try either | yes |
| H0, `nocheck` | none with a try | none in any of the 6 tries; 1,347 replies 5.5 s after one | **no** |
| H0, `nocheck` | a try in each run | 2 in each | yes |
| H0 | CPU at most 2 % above | 23.73 to 23.84 µs, +0.5 % | yes |
| F1 | the same | 20.19 to 20.08 µs, -0.5 % | yes |
| A1-1k | rate at most 2 % below | 564,321 to 568,660 a second, +0.8 % | yes |
| S1 | 1 socket at the end, at most 6 changes | 1, 4 changes in each | yes |
| S2 | at most 18 changes | 2 to 4 | yes |
| F1, small buffer | success not below | 87.45 to 87.50 % | yes |
| | CPU at most 5 % above | 20.11 to 20.12 µs, +0.0 % | yes |

The tries of 1 socket in H0:

| | `base` | `nocheck` |
|---|---|---|
| tries, and how many lost replies | 12, 11 | 6, 0 |
| how long they lasted | 1.0 to 6.0 s | 40 to 919 ms |
| the fullest buffer | 100 % in 11 | 25 to 43 % |

- **The rule that failed.** In run 3 the engine went back after 221 ms, with the buffer at
  29 % at most. In the 5 s after that it was never above 34 %. Then a pulse filled it with
  2 sockets in use. That is the other fault, below, and not what the try did, but the rule
  did not make that distinction.
- **2 sockets overflow without a try**, with every build: in 3 of 6 runs of `base`, 4 of 6 of
  `fix` and 3 of 3 of `nocheck`, 63 to 7,090 replies in a run, of 15 million. It is the only
  loss that `fix` has left in H0: 99.96 to 100 % of the pings succeeded, against 99.80 to
  99.97 % with `base`.
- **The engine sees what the kernel does.** When it went back for the first two times, it
  read 27.6 and 29.6 %; `rxq.csv` has 27.6 and 30.0 % within 0.5 ms of that.
- **The small buffer** gains too. `base` tried 1 socket once in each run of F1 and lost 1,142
  to 22,403 replies in the run; `fix` made no try and lost 32 to 186.

## Conclusion

A try of fewer sockets no longer loses replies: where 11 of 12 did, none of 6 does. The
change stays. It costs nothing that these rows can show. One rule failed, for a loss 5 s
after a try that had ended in time.

What it does not do:

- In a load like H0 the engine now keeps 2 sockets and does not try 1.
- 2 sockets can still overflow there. The standing queue does not see the pulses, so the
  engine does not grow to 4. Growing by the fill of the buffer as well could prevent that;
  it needs a plan of its own.

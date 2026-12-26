# Growing when sends are slow, the calibration

## Question

A burst that meets 1 socket loses thousands of pings before the engine grows, if it fills no
receive buffer ([scale-cycles](scale-cycles.md)): they time out waiting to be sent. A Ping
knows how long its packet waited, and could wake the governor. How long is too long?

## Change

`a98aaa6` decides as `91109d7`. It also counts, every 10 ms, the sends that waited longer than 5,
10, 20 and 40 ms, and logs the counts of each such look that has any. The commit after it takes
that back.

The rule to calibrate: grow when so many looks in a row, 10 ms apart, each have a send that
waited longer than the limit. More than one, as a process that was held up has many slow sends
at once, and that is no queue. The pairs: 10, 20 or 40 ms, and 2 or 3 looks.

## Run it

13 runs, about 40 minutes. Prepare the hosts as in the [runbook](../../bench/load/README.md),
then, from the top of the repository:

```sh
nix run .#load -- experiment slow-sends-calibration
cd bench/load/results/DATE-slow-sends-calibration
../../bin/ieload slow-sends */*/*/
```

For each run and pair that prints the longest from the start of a burst to the moment the
engine would have grown, and the false alarms: those outside the bursts in S1 and S3, and all
in the other rows. Only looks with fewer than 4 sockets in use count, and only the measured
time. The first second after a burst does not count as light load.

| rows | runs | shows |
|---|---|---|
| S3, 3 cycles of 60 / 60 s, and S1 | 3 each | how soon each pair sees a burst, and false alarms in the light load |
| F1, H2-40 | 3 each | false alarms in steady loads |
| H0, 150 s | 1 | false alarms with pulses; for information |

## Expect

Written before the runs. The choice:

1. only pairs that see each burst within 100 ms, and have no false alarm in S1 and S3;
2. of these, the one with the fewest alarms in F1 and H2-40;
3. if equal, the higher limit, and then more looks.

If no pair is left after the first step, the approach is wrong, and nothing is changed.

With 1 socket about 140,000 a second go out and 250,000 come, so 20 ms of queue should be there
about 25 ms after the start of a burst, and 40 ms after 50 ms. The light load waits up to 8 ms
in bunches, so 10 ms may be too low.

## Results

2026-12-25, 13 runs, all valid: `bench/load/results/2026-12-25-slow-sends-calibration`.

| limit, looks | burst seen after, 12 bursts | false alarms in S3 and S1 | F1, H2-40 | H0 |
|---|---|---|---|---|
| 10 ms, 2 | 0.034 s at most | **4, in all 3 runs of S1** | 0 | 1 |
| 10 ms, 3 | 0.044 s | 0 | 0 | 0 |
| 20 ms, 2 | 0.047 s | 0 | 0 | 0 |
| 20 ms, 3 | 0.057 s | 0 | 0 | 0 |
| 40 ms, 2 | 0.070 s | 0 | 0 | 0 |
| **40 ms, 3** | 0.080 s | 0 | 0 | 0 |

- The engine itself had 2 sockets 0.5 to 0.8 s after the start of the bursts of S3.
- F1 was at 1 or 2 sockets for at least part of the time, and none of its sends waited 5 ms.
- **H2-40 proves nothing here:** it had 4 sockets all the time, where no alarm counts. It had
  looks with sends slower than 40 ms, so with fewer sockets there would be alarms, and rightly.

## Conclusion

**40 ms and 3 looks**, by the rule above: 5 pairs passed the first step, all without alarms
in F1 and H2-40, so the highest limit and the most looks win.

That is the slowest of the five. It sees a burst 0.02 s before the timeout of 100 ms, so some
pings of a burst may still be lost. Whether they are few enough is for the next experiment.

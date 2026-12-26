# Scaling up and down for 4 hours

## Question

Does scaling still work after hours of it, as fast as at first, and does it leak memory,
descriptors or goroutines?

## Change

None. This is the engine of [slow-sends](slow-sends.md), `904b718`, and the load of its
`quick`: 120 cycles of a burst of 60 s and a light load of 60 s. It is run only if that
experiment passes. It was planned for `91109d7`, which did not pass
[scale-cycles](scale-cycles.md).

## Run it

1 run, 4 hours, from the top of the repository, with the hosts prepared as in the
[runbook](../../bench/load/README.md):

```sh
nix run .#load -- experiment scale-cycles-soak
cd bench/load/results/DATE-scale-cycles-soak
../../bin/ieload cycles -up 250ms soak/S3/1
```

The raw data stay on this machine. For another length, change `CYCLES` in the conf, or use
`OVERRIDE` with `pass`, as in [scale-cycles](scale-cycles.md).

## Expect

Written before the run. The rules of [slow-sends](slow-sends.md) for `quick`, for each cycle
and the run, and for when a run is valid, and:

| what | rule |
|---|---|
| drift | the times up and down of the last 12 cycles at most 1 s longer than those of cycles 2 to 13 |
| leaks | the same cycles, at the end of the light load: no more descriptors, at most 10 goroutines more, memory (RSS) at most 10 % more |

All are medians. The first cycle is left out, as the sockets are opened in it. If a rule
fails, that is reported, and no limit is changed to fit.

## Results

Not run yet.

# Scaling up and down for 4 hours

## Question

Does scaling still work after hours of it, as fast as at first, and does it leak memory,
descriptors or goroutines?

## Change

None. This is the engine of [scale-cycles](scale-cycles.md), `91109d7`, and its load: 120
cycles of a burst of 60 s and a light load of 60 s. It is run only if that experiment passes.

## Run it

1 run, 4 hours, from the top of the repository, with the hosts prepared as in the
[runbook](../../bench/load/README.md):

```sh
nix run .#load -- experiment scale-cycles-soak
cd bench/load/results/DATE-scale-cycles-soak
../../bin/ieload cycles soak/S3/1
```

The raw data stay on this machine. For another length, change `CYCLES` in the conf, or use
`OVERRIDE` with `pass`, as in [scale-cycles](scale-cycles.md).

## Expect

Written before the run. The rules of [scale-cycles](scale-cycles.md) for each cycle and the
run, and:

| what | rule |
|---|---|
| drift | the times up and down of the last 12 cycles at most 1 s longer than those of cycles 2 to 13 |
| leaks | the same cycles, at the end of the light load: no more descriptors, at most 10 goroutines more, memory (RSS) at most 10 % more |

All are medians. The first cycle is left out, as the sockets are opened in it. If a rule
fails, that is reported, and no limit is changed to fit.

## Results

Not run. [scale-cycles](scale-cycles.md) did not pass: pings are lost at the start of a burst,
until the engine has more than 1 socket.

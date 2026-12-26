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

2026-12-26, hp1 to hp3, `904b718`. The run is valid, and every rule holds in all 120 cycles.

| what | rule | result |
|---|---|---|
| replies in the run | at least 99.99 % | 99.9998 %: 4,298 pings lost of 1.98 billion |
| replies in the worst cycle | at least 99.9 % | 99.998 % |
| 2 sockets after | 0.25 s | 0.04 to 0.10 s |
| 4 sockets after | 5 s | 0.08 to 0.57 s |
| 1 socket after | 25 s | 20.0 to 20.3 s |
| changes in a cycle | at most 6 | 4 in each |

| median | cycles 2 to 13 | last 12 | rule |
|---|---|---|---|
| 2 sockets after | 0.06 s | 0.06 s | at most 1 s longer |
| 4 sockets after | 0.53 s | 0.53 s | at most 1 s longer |
| 1 socket after | 20.17 s | 20.14 s | at most 1 s longer |
| memory (RSS) | 215.3 MB | 216.8 MB, +0.7 % | at most 10 % more |
| descriptors | 12 | 12 | no more |
| goroutines | 10,018 | 10,018 | at most 10 more |

The run is valid only by the rule for that as changed in [slow-sends](slow-sends.md): hp2 did
not answer 21 of the 1.98 billion requests, all within a second, and its kernel counted 21
failed sends. By the older rule it would have had to be repeated.

## Conclusion

Scaling up and down works after 4 hours as at first, and leaks nothing that this run can show.

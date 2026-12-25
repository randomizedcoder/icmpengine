# The tracker in shards

## Question

With several sockets per family the next limit is the lock of the tracker of
outstanding requests, `e.mu` ([several sockets](sockets.md)): with 4 sockets
the receivers spend 90 % of their time waiting for it, while 29 % of the CPU is
idle. Does one tracker per socket raise the ceiling, and how much of the gain
comes from cheaper work under the lock alone?

## Change

[tracker-sharding.md](../tracker-sharding.md) has the design. Two engines, so
that the shards are not credited with the gains of the cheap fixes:

| build | commit | what |
|---|---|---|
| `cheap` | `f8f67d8` | one tracker and one lock, with the fixes of step 2 that were kept: one lookup, one result channel, a faster address hash |
| `shards` | `a8dc8f9` | one tracker, lock and expirer per socket index |

This was planned with 149 runs, and cut to 50 before any was made.
[Latency and jitter](latency-jitter.md) has since shown what the shards do under
load with delayed replies, so what is left is the rows without delay. The engine
from before step 2 is left out (the microbenchmarks in the design cover it), and
2 and 8 sockets are in [auto-sockets](auto-sockets.md).

## Run it

50 runs, a little over an hour. Prepare the hosts as in the
[runbook](../../bench/load/README.md), then, from the top of the repository:

```sh
nix run .#load -- experiment tracker-shards --dry-run   # what it will do
nix run .#load -- experiment tracker-shards
```

It makes the two builds itself. The variants are in
[`tracker-shards.conf`](../../bench/load/experiments/tracker-shards.conf).
Results go to `results/<date>-tracker-shards/<variant>/`; compare the
`summary.md` of each.

| variants | rows | what for |
|---|---|---|
| `cheap-s1`, `cheap-s4` | A1-100, A1-1k, A5-c1, F1 | one lock, with 1 and 4 sockets |
| `shards-s1`, `shards-s4` | the same | as many shards as sockets |
| `cheap-s4-prof`, `shards-s4-prof` | A1-1k | where the time goes |

A5-c1 is short Pings.

## Expect

Written before the run.

- **Shards work** if with 4 sockets A1-1k sends at least 10 % more than `cheap`,
  and the wait for the lock in the block profile falls by more than half.
- **They do not** if the wait only moves elsewhere (the scheduler, the kernel's
  send path) and the rate stays put.
- The gain is capped at about 40 %: with 4 sockets hp1 was 71 % busy.
- With 1 socket, `shards` is within 2 % of `cheap`.
- No row gets worse by more than 2 %.

## Results

2026-12-24, `results/2026-12-24-tracker-shards`, kernel 7.2.6, go1.27.5, 8 CPUs.
50 runs, no failures. Medians of 3 runs, all valid; rate and CPU per packet were
within 4 % of each other in A5-c1 and `cheap-s4`, and within 3 % elsewhere.

| sockets | row | `cheap` sent/s | `shards` sent/s | | `cheap` µs CPU/packet | `shards` µs CPU/packet | |
|---|---|---|---|---|---|---|---|
| 4 | A1-100 | 348,368 | 518,688 | +49 % | 10.97 | 9.45 | -14 % |
| 4 | A1-1k | 276,991 | 537,148 | +94 % | 13.45 | 11.69 | -13 % |
| 4 | A5-c1 | 158,356 | 378,239 | +139 % | 21.09 | 16.41 | -22 % |
| 4 | F1 | 49,999 | 49,999 | | 21.81 | 20.67 | -5 % |
| 1 | A1-100 | 227,825 | 228,336 | +0.2 % | 10.01 | 10.01 | 0 |
| 1 | A1-1k | 189,843 | 188,889 | -0.5 % | 12.32 | 12.31 | -0.1 % |
| 1 | A5-c1 | 153,372 | 158,721 | +3.5 % | 18.61 | 18.13 | -2.6 % |
| 1 | F1 | 49,999 | 49,999 | | 19.97 | 20.07 | +0.5 % |

Success is the same in every pair: 100 %, and 87.5 % in F1, which is all it can have.

The block profile of A1-1k with 4 sockets, one run each, as time summed over all
goroutines:

| waiting for | `cheap` | `shards` |
|---|---|---|
| a mutex, nearly all of it in `sendPacket` | 5.09 h | 0.80 h |
| the write lock of a socket | 0.16 h | 2.87 h |

The profiled run of `cheap` is marked invalid: hp2 answered 94 fewer requests than it
received, of 237,000 a second. That does not touch the profile, and no number in the
first table comes from it.

## Conclusion

- **Shards work.** With 4 sockets A1-1k sends 94 % more, where 10 % was asked, and
  the wait for the lock falls by 84 %, where half was asked.
- **The cap of 40 % was wrong.** It took the cost of a packet as fixed, but a packet
  also gets 13 % cheaper without the fight for the lock, and `cheap` used only 3.7 of
  the 8 CPUs here, not 71 %.
- **One socket pays nothing.** The rate and the CPU per packet stay within 1 %, except
  in A5-c1, which is better by 3 %, about as much as its runs differ.
- No row is more than 2 % worse in rate or CPU per packet. The RTT is not free: with 4
  sockets the median rises from 74 to 106 µs in A5-c1, at more than twice the rate,
  and from 62 to 86 µs in F1, at the same rate. This was not looked into.
- **The next limit is the write lock of the socket**, which now has most of the wait
  that is not for replies.

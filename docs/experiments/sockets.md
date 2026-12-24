# Several sockets per family

## Question

One socket per address family limits the engine to about 200k requests a second:
Go lets one write at a time through a socket, at about 5.5 µs each
([send time at the write](send-time.md)). Do more sockets raise that limit, and
what is the next one?

## Change

`WithSockets(n)` (default 1): n sockets per family, each with its own receivers.
A target always uses the socket its address hashes to. The tracker of
outstanding requests and its lock, `e.mu`, are still shared.

## Run it

46 runs, about an hour. Prepare the hosts as in the
[runbook](../../bench/load/README.md), then:

```sh
cd bench/load
./experiment.sh sockets --dry-run   # what it will do
./experiment.sh sockets
```

The variants are in [`sockets.conf`](../../bench/load/experiments/sockets.conf).
Results go to `results/<date>-sockets/<variant>/`; compare the `summary.md` of
each.

| variants | rows | what for |
|---|---|---|
| `s1`, `s2`, `s4`, `s8` | A1-100, A1-1k, A1-10k, F1 | 1, 2, 4 and 8 sockets, 2 receivers each |
| `s1-nomix` … `s8-nomix` | F1 without the netem mix | the same, with no loss or delay added |
| `s1-r8` | A1-1k | control: 1 socket with 8 receivers, as many as `s4` has. A gain here would come from the receivers, not the sockets |
| `s1-prof` … `s8-prof` | A1-1k | where the time goes at each count |

To see the sockets during a run: `ssh root@hp1 'ss -anp | grep ieload'`, or one
line per socket in `/proc/net/icmp`.

## Expect

Written before the run.

- **It works** if A1-1k and A1-10k send clearly more than 210k a second with
  more sockets, the write delay falls, and A1-10k's success rises from 76 %.
  The responder answers about 1M a second, so it is not in the way.
- **It does not** if the rate stays where it is and the waiting moves from
  `fdMutex` to `e.mu` in the block and mutex profiles. The tracker then has to
  be split as well.
- `s1-r8` is no faster than `s1`: receivers of one socket read one at a time.
- `s1` is within about 2 % of the [previous results](send-time.md): one socket
  costs what it did.
- F1 is far below the ceiling, so it should change little; if it costs more CPU
  per packet, that is the price of the extra receivers.

## Results

2026-12-24, `results/2026-12-24-sockets`, engine `5a1332c`, kernel 7.2.6,
go1.27.4, 8 CPUs, batch 32, stamps on. 46 runs, all valid, no socket or NIC
drops. Means of 2 runs; the two were within about 2 % of each other in sent/s and
CPU. The delays are the upper bounds of histogram buckets, so read them
as orders of magnitude.

| row | sockets | sent/s | against 1 | µs CPU/packet | CPU cores | success % | write delay p50 / p99 µs | read delay p50 / p99 µs |
|---|---|---|---|---|---|---|---|---|
| A1-100 | 1 | 206,914 | | 11.29 | 2.34 | 100 | 512 / 2,048 | 16 / 128 |
| | 2 | 309,186 | +49 % | 11.31 | 3.50 | 100 | 32 / 256 | 32 / 256 |
| | 4 | 300,416 | +45 % | 12.16 | 3.65 | 100 | 8 / 128 | 32 / 512 |
| | 8 | 291,411 | +41 % | 13.26 | 3.86 | 100 | 8 / 64 | 32 / 512 |
| A1-1k | 1 | 170,018 | | 13.86 | 2.36 | 100 | 8,192 / 32,768 | 16 / 256 |
| | 1, 8 receivers | 170,288 | 0 % | 13.90 | 2.37 | 100 | 8,192 / 32,768 | 16 / 128 |
| | 2 | 222,160 | +31 % | 15.74 | 3.50 | 100 | 64 / 1,024 | 4,096 / 8,192 |
| | 4 | 240,999 | +42 % | 15.71 | 3.79 | 100 | 64 / 512 | 2,048 / 8,192 |
| | 8 | 245,874 | +45 % | 15.26 | 3.75 | 100 | 64 / 512 | 1,024 / 4,096 |
| A1-10k | 1 | 153,213 | | 16.28 | 2.49 | 76.24 | 48 / 131,072 | 16 / 1,024 |
| | 2 | 168,777 | +10 % | 19.02 | 3.21 | 99.93 | 64 / 1,024 | 65,536 / 131,072 |
| | 4 | 178,731 | +17 % | 19.23 | 3.44 | 99.98 | 64 / 512 | 65,536 / 131,072 |
| | 8 | 181,570 | +19 % | 19.20 | 3.49 | 99.99 | 64 / 512 | 65,536 / 131,072 |

F1 offers a fixed rate, about 55k a second, so only its cost and delays can
change:

| sockets | µs CPU/packet | against 1 | RTT p99 µs | write delay p99 µs | late | no mix: µs CPU/packet | success % |
|---|---|---|---|---|---|---|---|
| 1 | 21.43 | | 305 | 2,048 | 982 | 20.94 | 99.84 |
| 2 | 21.99 | +2.6 % | 285 | 512 | 3,522 | 21.69 | 99.95 |
| 4 | 22.92 | +7.0 % | 250 | 256 | 1,040 | 22.46 | 99.96 |
| 8 | 23.97 | +11.9 % | 237 | 128 | 718 | 23.51 | 99.95 |

Where A1-1k waits, from one profiled run each (they send 9–14 % less than the
measured runs; the waiting is summed over all goroutines):

| sockets | waiting for a socket's write lock, s | waiting for a mutex, s | receivers' time spent waiting for `e.mu` | idle CPU |
|---|---|---|---|---|
| 1 | 56,325 | 112 | 4 % | 44 % |
| 2 | 1,078 | 9,056 | 79 % | 31 % |
| 4 | 577 | 18,233 | 90 % | 29 % |
| 8 | 406 | 24,066 | 95 % | 30 % |

The mutex is `e.mu`: with 4 sockets, 74 % of the mutex delay is caused by
`sendPacket` and 22 % by `handleBatch`, each at its unlock of `e.mu`. The
receivers' share is `handleBatch`'s blocked time over the number of receivers
times the run; idle is the idle functions' share of the cycles in `perf`.

## Conclusion

- **It works.** The ceiling rises from about 207k to 309k a second in A1-100,
  and by 42 % in A1-1k with 4 sockets. A1-10k no longer loses a quarter of its
  requests.
- **It is the sockets, not the receivers:** 8 receivers on one socket change
  nothing.
- **One socket costs what it did:** within 2 % of the
  [previous results](send-time.md) in every row.
- **The gain stops at 2 to 4 sockets.** A1-100 is fastest with 2, and 8 add at
  most 2 % to what 4 give.
- **The next limit is `e.mu`.** The write lock is all but gone from the
  profile, the wait for `e.mu` has grown from 112 s to 18,233 s, and nearly a
  third of the CPU is idle. The receivers spend most of their time waiting for
  it, so replies now queue in the sockets: that is the read delay. In A1-10k
  it is about 65 ms of a 100 ms timeout, so its success rate has little margin.
- **It is not free below the ceiling:** F1 costs 2.6 % more CPU per packet with
  2 sockets and 7 % with 4, in return for a shorter wait to write. A1-1 was not
  run.

Recommended, not yet decided: split the tracker and `e.mu` next, and keep the
default at 1 until that is measured, since it may change the best number.
Until then, 2 to 4 sockets suit an engine that sends more than about 150k a
second.

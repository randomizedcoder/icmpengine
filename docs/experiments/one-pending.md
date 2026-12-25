# One tracker entry per Ping

## Question

`Ping` allocated a tracker entry for every packet of its count, though it only
ever has one packet outstanding: three quarters of all bytes allocated in F1. And
a receiver hashed the address of every reply to find its shard, though the kernel
gives a reply to the socket that sent the request. What do the two changes save
in a loaded engine?

## Change

| build | commit | what |
|---|---|---|
| `shards` | `a8dc8f9` | before both |
| `entry` | `4dc661d` | one tracker entry per Ping, used by its packets in turn |
| `socket` | `e17a707` | also: a reply is looked up in the shard of its socket |

In microbenchmarks, `entry` takes a Ping of 10 packets from 2,528 to 1,216 bytes,
and `socket` takes 5 to 10 % off matching a batch of replies.

## Run it

27 runs, a little over half an hour. Prepare the hosts as in the
[runbook](../../bench/load/README.md), then, from the top of the repository:

```sh
nix run .#load -- experiment one-pending --dry-run   # what it will do
nix run .#load -- experiment one-pending
```

It makes the three builds itself. The variants are in
[`one-pending.conf`](../../bench/load/experiments/one-pending.conf): each build
with 4 sockets, in A1-1k (the ceiling, 100 packets a Ping), F1 (open loop, late
replies) and H3 (20,000 in flight), 3 times.

## Expect

Written before the run.

- CPU per packet falls by 1 to 3 % in F1 with `entry`, from less allocation and
  garbage collection (GC was about 4.5 % of the CPU in H0), and by about 1 % more
  with `socket`.
- `gc_cpu_pct` falls in every row.
- **A change is reverted** if any row gets more than 2 % worse in CPU per packet
  than the build before it, or if `entry` does not allocate fewer bytes per Ping.

## Results

2026-12-24, `results/2026-12-24-one-pending`, kernel 7.2.6, go1.27.5, 8 CPUs, 4
sockets. 27 runs, all valid. Medians of 3 runs, whose rate and CPU per packet were within
1.3 % of each other.

| row | build | sent/s | µs CPU/packet | against the build before | GC % of CPU | success % |
|---|---|---|---|---|---|---|
| A1-1k | `shards` | 542,635 | 11.58 | | 0.61 | 100 |
| | `entry` | 570,191 | 10.98 | -5.2 % | 0.12 | 100 |
| | `socket` | 567,190 | 11.02 | +0.4 % | 0.11 | 100 |
| F1 | `shards` | 49,999 | 20.74 | | 1.89 | 87.5 |
| | `entry` | 49,999 | 20.07 | -3.2 % | 1.12 | 87.5 |
| | `socket` | 49,999 | 20.12 | +0.2 % | 1.14 | 87.5 |
| H3 | `shards` | 99,964 | 29.03 | | 4.41 | 100 |
| | `entry` | 99,998 | 28.34 | -2.4 % | 3.43 | 100 |
| | `socket` | 99,998 | 28.35 | 0 | 3.54 | 100 |

87.5 % is all that F1 can have: 1 in 8 targets answers after the timeout. The biggest
heap in F1 fell from 119 to 101 MB.

## Conclusion

- **`entry` stays.** It saves 2 to 5 % of the CPU per packet in every row, and raises
  the ceiling by 5 %. That is more than the 1 to 3 % expected, and most in A1-1k, with
  100 packets a Ping. Garbage collection explains only 0.5 to 1 point of it; the rest
  was not measured, but making the entries is the obvious candidate.
- **`socket` makes no difference that can be measured under load.** The 1 % expected
  did not come: the gain in the microbenchmark is a small part of a real packet. It
  stays, as no row is 2 % worse, and as adaptive sockets need it: a reply is found
  even if the number of sockets has changed since its request.
- `gc_cpu_pct` falls in every row with `entry`, as expected, and stays with `socket`.

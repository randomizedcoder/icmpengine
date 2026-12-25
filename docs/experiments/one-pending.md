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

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

Not run yet.

## Conclusion

To decide from the results: the default for `WithSockets`, and whether to split
the tracker.

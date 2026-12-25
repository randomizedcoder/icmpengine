# Adaptive sockets, the calibration

## Question

Do the three policies work on hp1 as they do in the tests, and is any threshold so far
off that the [experiment](auto-sockets.md) would only measure that?

## Change

`WithAutoSockets(4)` with each of the policies `queue`, `standing` and `climb`, all of
engine `2f2b862`. [auto-sockets.md](auto-sockets.md) describes them.

The rules, set before: these runs are not results. A threshold may be changed once, with
the old and the new value written here. After that nothing changes.

## Run it

15 runs, about 21 minutes. Prepare the hosts as in the
[runbook](../../bench/load/README.md), then, from the top of the repository:

```sh
bash bench/load/watch-sockets.sh > sockets.txt & w=$!
nix run .#load -- experiment auto-sockets-calibration
kill $w
```

`sockets.txt` has the number of ICMP sockets the kernel has on hp1, looked at every
0.25 s, with a line for each change: Unix time, IPv4, IPv6. To compare, add `t` of a
change in a run's `summary.json` (`sockets.changes`) to its `warm_end_unix`.

| row | load | why |
|---|---|---|
| A1-100 | 100 targets, closed loop | few targets, so queues are short even at the ceiling |
| A1-1k | 1,000 targets, closed loop | gains most from 4 sockets |
| F1 | 50k a second, late replies | needs only 1 socket |
| H0 | 100k a second, open loop | in between |
| S1 | 25k a second in bunches, 250k from 30 to 60 s | the fault of the first version |

## Expect

From the plan, before the runs: the kernel's count agrees with `Engine.Sockets()`. The
policies do what is expected of them in [auto-sockets.md](auto-sockets.md#expect): 1
socket in F1, 4 in A1-1k, up and down again in S1.

## Results

2026-12-24, 23:14 to 23:35, `results/2026-12-24-auto-sockets-calibration`, kernel 7.2.6,
go1.27.5, harness `86cec37`. 15 runs, all valid, **one per cell: a first look, not a
comparison**. (They were made with a conf file outside the repository that was the same as
`auto-sockets-calibration.conf`, and the loop that is now `watch-sockets.sh`.)

| row | `queue` sockets | sent/s | `standing` sockets | sent/s | `climb` sockets | sent/s |
|---|---|---|---|---|---|---|
| A1-100 | 2 | 395,862 | 4 | 524,344 | 4, tries 2 | 516,663 |
| A1-1k | 4 | 557,500 | 4 | 554,487 | 4, tries 2 | 544,697 |
| F1 | 1, then 2 | 49,999 | 1 and 2 | 49,999 | 1, tries 2 | 49,999 |
| H0 | 4 | 99,990 | 2, tries 1 | 99,545 | 1 to 4 | 99,977 |
| S1 | 2, 4, 2 | 100,569 | 1, 4, 1 | 99,538 | 1, 4, 2, 1 | 99,281 |

| row | `queue` changes | success % | `standing` changes | success % | `climb` changes | success % |
|---|---|---|---|---|---|---|
| A1-100 | 1 | 100 | 2 | 100 | 6 | 100 |
| A1-1k | 2 | 100 | 2 | 100 | 6 | 100 |
| F1 | 1 | 87.5 | 3 | 87.5 | 4 | 87.5 |
| H0 | 2 | 100 | 3 | 99.33 | 15 | 99.85 |
| S1 | 3 | 100 | 4 | 99.83 | 8 | 99.84 |

87.5 % is all that F1 can have. The changes include those of the warm-up.

**The kernel agrees.** All 25 times that a run reached a new highest number of sockets,
the kernel had as many within 0.26 s, about the time between two looks. A step down
does not show there, as sockets stay open.

## Conclusion

**No threshold was changed.** What was seen, and why nothing follows from it:

- `queue` stops at 2 sockets in A1-100, where 4 give a third more. Its threshold of 32
  packets to send is too high there: at a median wait of up to 64 µs and 198k a second per
  socket, some 13 wait. But the light load of S1 passes 32 already, and keeps it at 2.
  No single value is right for both; that is the weakness of the signal, not of the value.
- `standing` holds 1 socket in the light part of S1, the fault it was made for, grows 0.8 s
  into the burst and is back at 1 after it. In F1 it does use 2 at times, which was not
  expected.
- `climb` makes 8 changes in S1, where the experiment allows 6, and will probably fail
  there. Its tries come from its schedule, not from a threshold. The rule was set before
  and stays.
- **A try with fewer sockets is not free.** In H0 `standing` went from 2 sockets to 1
  for 3.8 s, and the socket's buffer dropped 39,868 replies: 0.67 % of the run.
- That one socket loses replies at 100k a second also makes H0 a harder load than its
  rate says. `s1` in the experiment shows what it loses all the time.

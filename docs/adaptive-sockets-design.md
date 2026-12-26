# Adaptive sockets: approaches, history and choice

How should the engine choose its number of sockets? This document compares seven
approaches, picks three to implement, and says how an experiment on the lab hosts
chooses between them. [adaptive-sockets.md](adaptive-sockets.md) describes what is
implemented now.

## Problem

- One ICMP socket is the limit of a busy engine: with delayed replies, one tracker
  shard and socket handled 144k packets a second, and four 288k
  ([latency-jitter](experiments/latency-jitter.md)).
- A quiet engine pays for sockets it does not need: 2.6 % more CPU per packet with 2,
  7 % with 4, 12 % with 8, at 50k a second ([sockets](experiments/sockets.md)).

So every fixed number is wrong for some load. Two mistakes are possible, and they
cost differently. Too few sockets loses throughput and, when the receive buffer
overflows, replies: a target that is up looks down. Too many costs a few percent of
CPU. **When in doubt, have too many, but not for long.**

The first version showed how it can go wrong. A load of 25k packets a second, which
one socket handles easily, sends in bunches. By chance two samples saw long queues,
and the engine grew to 2 sockets and stayed there.

## Requirements

1. Within 5 % of the best fixed number, in rate when busy and in CPU when quiet.
2. Grow within 2 s of a burst; give the sockets back after it.
3. No flapping: a change can alter a target's ICMP identifier, and so its path
   through routers that balance load by it.
4. No cost per packet that shows: no allocation, no additional clock read, no
   additional lock.
5. Nothing for the user to tune. One option, the maximum.
6. No harm if it is wrong: never lose a reply because the number changed.

## What can be measured

| signal | where | cost per packet | what it does not tell |
|---|---|---|---|
| packets to send, waiting | start of the turn in `Ping` to the end of the write | none new: both times are read for the RTT | whether the wait is for a lock another socket would relieve |
| replies to read, waiting | the kernel's receive timestamp to the read | none new | nothing without kernel timestamps |
| packets sent, replies read | a counter under the shard's lock | none new | whether more was wanted |
| active addresses | the shard's map | none | their rate |
| time a socket is busy | around each system call | two clock reads | |
| RTT | known | none | whether the network or the host was slow |

By [Little's law](https://econpapers.repec.org/RePEc:inm:oropre:v:9:y:1961:i:3:p:383-387)
(1961), the mean number waiting is the arrival rate times the mean wait. So the sum of
all waits in an interval, divided by the interval, is the mean queue length, and the
queue itself never has to be counted.

## History

Choosing a number of workers from the load is an old problem. The answers differ
mostly in the signal they trust.

**Queue length.** [SEDA](https://www.cs.princeton.edu/courses/archive/fall04/cos518/papers/seda.pdf)
(2001) built servers from stages, each with a queue and a pool of threads. A controller
samples the queue and adds a thread when it is longer than a threshold, up to a
maximum; threads that stay idle are removed. In the paper's example it samples every
2 s, with a threshold of 100 entries, at most 20 threads, and removal after 5 s idle.
Our first version is this design.

**Standing queue.** [CoDel](https://www.rfc-editor.org/rfc/rfc8289.txt) (RFC 8289,
2018) separates two kinds of queue. One absorbs a burst and then drains, which is what
a buffer is for. The other never drains, and only adds delay. The *minimum* over an
interval tells them apart, where a mean does not. It measures the time in the queue,
which does not depend on the speed of the link.

[Shenango](https://www.usenix.org/system/files/nsdi19-ousterhout.pdf) (2019) applies it
to CPU cores. Every 5 µs it looks for items that were already queued at the last look,
and if it finds one the application gets one more core. The authors found that "the
duration of queuing is a more robust signal than the length of a queue, because using
queue length requires carefully tuning a threshold parameter".
[Caladan](https://pdos.csail.mit.edu/papers/caladan:osdi20.pdf) (2020) also uses
queueing delay, next to signals of interference.
[McClure et al.](https://www.usenix.org/conference/nsdi22/presentation/mcclure) (2022)
compared such policies for small tasks. A fixed allocation was often better than a
changing one, and policies that give a core back only when it finds no work were slow
to do so. For us: change rarely, and make shrinking an active rule.

**Hill climbing.** Try another number and keep it if throughput improves. The .NET 4
[thread pool](https://learn.microsoft.com/en-us/archive/msdn-magazine/2010/september/concurrency-throttling-concurrency-in-the-clr-4-0-threadpool)
does this, described in a
[paper of 2009](https://research.google/pubs/applying-control-theory-in-the-real-world-experience-with-building-a-controller-for-the-net-thread-pool/).
Its main trouble was noise. It varies the number of threads as a wave and looks for the
same wave in the throughput. The article names two drawbacks: it is always off by at
least one thread, and it adapts slowly.
[Net DIM](https://docs.kernel.org/networking/net_dim.html) in Linux tunes interrupt
moderation in the same way. It counts only differences above a percentage, and waits
longer after steps that brought nothing.

**Utilisation.** Linux's `schedutil` sets the frequency to
[1.25 × utilisation × maximum](https://docs.kernel.org/admin-guide/pm/cpufreq.html).
Kubernetes' [autoscaler](https://kubernetes.io/docs/tasks/run-application/horizontal-pod-autoscale/)
scales the replicas by the ratio of the metric to its target, ignores a difference of
less than 10 %, and has a stabilisation window against flapping.

**Latency gradient.** [TCP Vegas](https://cs.arizona.edu/sites/default/files/TR94-04.pdf)
(1994) compares the rate with the one expected from the lowest RTT; the difference is
its own data queued in the network. Netflix's
[concurrency-limits](https://github.com/Netflix/concurrency-limits) uses that for the
number of requests a server accepts.

**One per CPU.** Linux's [XPS](https://docs.kernel.org/networking/scaling.html) maps
CPUs to transmit queues, so that they do not contend for a queue's lock. The number
follows from the hardware and not from the load.

## Approaches

| approach | for us | against us |
|---|---|---|
| **1. Mean queue length** (SEDA) | implemented; reacts in half a second; no cost | takes a bunch for an overload; absolute thresholds; short queues do not say whether fewer sockets would do |
| **2. Standing queue** (CoDel, Shenango) | ignores bunches, the fault we saw; its thresholds need less care | a little work per packet; the same blind spot when shrinking |
| **3. Hill climbing** (.NET, Net DIM) | measures the gain itself, so no queue threshold; shrinks naturally | each try disturbs the load; sees nothing below saturation; misled by noise and by a load that changes |
| 4. Target utilisation (schedutil, HPA) | simple, proven | two more clock reads per system call; the capacity of a socket must be known, and depends on the host |
| 5. Latency gradient (Vegas) | no threshold for the rate | the RTT is what our user measures: jitter in the network would open sockets |
| 6. Number of destinations | trivial; never flaps | rows F1 and H0 have many targets and a low rate: 4 sockets, and 7 % more CPU |
| 7. A fixed number | predictable | wrong for some load; the baseline to beat |

**Implement 1, 2 and 3.** They are three different signals, all free or nearly so.
4 and 5 break requirements 4 and 1. For 6, the runs with 4 fixed sockets show the
cost, so it needs none of its own.

**Expected winner: 2.** The known fault is a bunch taken for an overload, which is
what a standing queue was invented for. Hill climbing should be weakest: most loads
of a monitoring tool are far below saturation, where the rate does not depend on the
number of sockets.

## What they share

One governor calls `next` of a strategy with a sample every 250 ms, or every second
when idle, and opens or stops using sockets. Independent of the strategy:

- The limit is the option's maximum, or GOMAXPROCS if lower.
- At least 2 active addresses per socket after growing: an address uses one socket.
- After a failed open, no growth for a minute.
- *The trial.* Short queues with 4 sockets do not say whether 2 would do: they may be
  what the 4 achieved. The only way to know is to try. The first try comes after 30 s;
  each one that proves wrong doubles the wait, up to 16 minutes.

**How a standing queue is seen without counting it.** Each shard sums the waits in
slots of 10 ms, 25 to a sample. A slot's sum divided by 10 ms is its mean queue, and
the standing queue is the third shortest of the 25: two slots in which the process was
held up do not hide a queue. A reply counts when it is read. A packet to be sent counts
at the Ping's next turn, when the Ping has the shard's lock anyway: Pings whose packets
come in a bunch have their next turns in a bunch too, so a bunch stays one. The price
is about 40 ns a packet in `BenchmarkPing`, 4 % of a benchmark that sends nothing, and
0.2 % of the 20 µs that a real packet costs. The limit set for it was 2 %.

They differ in this:

| | queue | standing | climb |
|---|---|---|---|
| signal | mean queue per socket | queue that remained in all but 2 of 25 slots of 10 ms | replies read per second |
| grow | above 32 to send or 256 to read, 2 samples | above 8 to send or 64 to read, 2 samples | keep a try that gains 5 % or more |
| shrink | rate below half for 10 s; trial after calm | the same | keep a try that loses less than 2 % |

Climbing needs two more rules. A rate that doubles or halves from one sample to the next
is another load: a try in progress is void, and the first try comes after 1 s instead of
30 s. And below 1,000 replies a second it uses 1 socket without a try, as so few replies
are too uneven to compare. It counts replies that came in time, so losing some counts
against a number of sockets.

A standing threshold is lower than a mean one because a standing queue of any length
is a fault; a few packets are left for noise. The numbers may be changed once, by the
calibration runs, before the experiment starts.

## How the experiment decides

Procedure, rows and results: [experiments/auto-sockets.md](experiments/auto-sockets.md).
The three strategies run against 1, 2 and 4 fixed sockets, 3 times each. The rules are
fixed before the runs.

**A strategy qualifies** if all of these hold:

- A1-1k, A1-10k, H6: rate within 5 % of the best of 1, 2 and 4 sockets.
- A1-1, F1, H0: at most 5 % more CPU per packet than the cheapest of 1, 2 and 4.
- S1 (one burst): grows within 2 s of it, shrinks after it, at most 6 changes.
- S2 (a burst every 20 s): at most 18 changes, 2 for each edge and 2 more.
- In every row the success rate is at most 0.1 points below that with 1 socket.

**The winner** has the smallest regret in its worst row. Regret is how many percent it
misses the best fixed number by: in rate for the closed loops and H6, in CPU per packet
for the others. Within 1 point of each other the simpler wins: queue, standing, climb.

`WithAutoSockets(4)` then becomes the default, and the losers are removed. If none
qualifies, the default stays 1 socket.

## Outcome

Measured on 2026-12-24 and 25: 178 runs, [results](experiments/auto-sockets.md).

| strategy | worst regret | qualifies |
|---|---|---|
| 1. queue | 60.4 % in A5-c1 | yes |
| **2. standing queue** | 17.6 % in A5-c1 | **yes, the winner** |
| 3. climb | 6.3 % in H0 | no: too much CPU in H0, too many changes in S1 |

**The standing queue is implemented, and `WithAutoSockets(4)` is the default.** The other
two are removed; `2f2b862` has all three. The engine without them was
[measured again](experiments/auto-sockets-final.md) and does the same.

The expectation held for the winner, but not for hill climbing. That came closest to the
best fixed number in its worst row, as it measures the gain itself. What rules it out is
the disturbance of its tries.

Against the requirements:

1. *Within 5 % of the best fixed number:* in 7 of 8 rows, within 4 %. Not in A5-c1, one
   packet per Ping, where it stays at 2 sockets and is 17.6 % below 4. It is twice as
   fast there as 1 socket, the default until now.
2. *Grow within 2 s:* the first step came after 0.6 s. The second, to 4 sockets, took 4
   to 8 s in S1, and 0.07 % of the pings of the run were lost.
3. *No flapping:* at most 5 changes in 90 s, in S2.
4. *No cost per packet that shows:* no allocation or clock read; 0.3 to 0.4 % of the CPU.
5. *Nothing to tune:* met.
6. *Never lose a reply because the number changed:* **not met.** A trial of 1 socket in H0
   overflowed the receive buffer in two of three runs, and lost 0.17 and 0.30 % of the
   pings. With 1 fixed socket it was 0.12 to 0.57 %.
   **Met since `02e2db4`:** the engine watches its receive buffers after a step down. In
   H0, 11 of 12 trials lost replies before, and none of 6 after:
   [results](experiments/shrink-loss.md).

An earlier version of this page advised to cut a trial short at the first dropped packet.
That is too late: the buffer goes from empty to full within a second, and the first drop is
already an overflow. So the engine goes back when a buffer is a quarter full.

2 sockets could also overflow in H0 without a trial, in pulses that the standing queue does
not see. Since `0d581f9` the engine also grows when a receive buffer fills: none of 6 runs
lost a reply, where 5 of 6 had, and S1 has 4 sockets after 0.6 s, which concerns 2:
[results](experiments/grow-by-fill.md).

Such a growth recorded the packet rate from before a burst, so the engine came down too
late. `91109d7` corrects that: it is back at 1 socket 20 s after each burst.

If a burst meets 1 socket and fills no buffer, only the standing queue helped, after 0.5 to
0.8 s. Until then 2 to 5 % of the pings timed out waiting to be sent:
[results](experiments/scale-cycles.md). So a packet that waited more than 40 ms to be sent now
wakes the governor, which grows after 3 looks, 10 ms apart, that each found one. The numbers
are from a [calibration](experiments/slow-sends-calibration.md), and its test is
[slow-sends](experiments/slow-sends.md). A Ping learns the wait from
the clock it reads after each write anyway, so this costs one comparison a packet. In all runs
the engine had 2 sockets within 0.08 s of a burst, and at least 99.999 % of the pings
succeeded. In 120 cycles over [4 hours](experiments/scale-cycles-soak.md) it got no slower and
leaked nothing; the longest growth took 0.10 s.

**Later, if it is worth it:** let the standing queue decide when to grow, with one climbing
step after it, which concerns 1. It has not been tried, and needs a plan and runs of its own.

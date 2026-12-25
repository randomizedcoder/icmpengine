# Adaptive sockets

`WithAutoSockets(max)` lets the engine choose how many sockets per address family
it sends from. `WithSockets(n)` keeps its meaning: exactly n.

[adaptive-sockets-design.md](adaptive-sockets-design.md) compares this with other
approaches, and their history.

## Why

One socket is the limit of a busy engine: 140k packets a second with delayed
replies, against 288k with four. A quiet engine pays for sockets it does not
need: 2.6 % more CPU per packet with 2 sockets, 7 % with 4 and 12 % with 8 at
50k a second. No fixed number suits every load.

## How it works

The code is in `governor.go`, which measures and changes, and `policy.go`, which
decides.

**Measuring.** Two mean queue lengths per socket, by Little's law: how long all
packets of an interval waited, divided by the interval and the sockets.

- *Send queue:* from the start of a packet's turn in `Ping` to the end of its
  write.
- *Reply queue:* from the kernel's receive timestamp to the read, for every
  reply, also one whose request has timed out already. Without timestamps it is
  0, and only the send queue counts.

The sums are kept in the shards, under locks that a packet takes anyway: no more
atomics, and no more clock reads. Both queues are needed. In the recorded runs
with one socket, 1,000 targets in a closed loop had 1,087 packets waiting to be
sent and 4 replies waiting; 60,000 targets with delayed replies had 3 to 10 to be
sent and about 10,000 replies waiting.

**Deciding.** A `policy` gets a sample every 250 ms, or every second while no Ping
is active, and returns the number of sockets. There are several, to be compared; one
will stay. For a load test another can be chosen when linking, with `-ldflags "-X
github.com/randomizedcoder/icmpengine.autoPolicy=NAME"`. The default, `queue`, works
like this:

- It doubles the sockets when the send queue is above 32 or the reply queue above
  256 on two samples in a row, up to `max` or GOMAXPROCS. There must be at least
  2 active addresses per socket afterwards, as an address uses one socket.
- It undoes the last growth when the packet rate has been below half of the rate at
  that growth for 10 s. The gap between the two rules prevents flapping.
- It also undoes the last growth when the queues have been short: when all that
  waited in 30 s would have made at most half of those limits on the sockets before
  the growth. A light load that sends in bunches can cause a growth by chance, and
  its rate never falls. Short queues may also be what the growth achieved, so this is
  a try: if the engine has to grow again within 10 s, the next try waits twice as
  long, up to 16 minutes.
- If a socket cannot be opened it logs that, and tries again after a minute.

**Changing.** Growing opens the sockets of every available family, or none, starts
their receivers, and then publishes the number. Shrinking only lowers the number:
the sockets stay open until `Close`, so late replies still arrive and growing
again is free. A Ping looks at the number before each packet, when it has none
outstanding, and moves to its new shard and socket.

**What a user can notice.** When the number changes, a target's ICMP identifier can
change between two packets of a Ping, and with it the path through routers that
balance load by it. Use `WithSockets` where that matters.

## Tests

All table-driven, with `description` and `expected`, in
`governor_internal_test.go` unless noted. They run with `-race`.

`TestQueuePolicy`: Pure; the maximum is 4 unless stated. The code has a few more boundary rows.

| kind | description | expected |
|---|---|---|
| positive | send queue 1,087 for 2 samples, 1 socket, 1,000 addresses | 2 |
| positive | reply queue 10,000, send queue 5, for 2 samples, 1 socket | 2 |
| positive | pressure stays high for 4 samples | 4 |
| positive | 4 sockets, rate below half for 10 s | 2 |
| negative | F1 as recorded: send queue 16, reply queue 24 | stays 1 |
| negative | one sample of pressure, then none | stays 1 |
| negative | pressure from a single address | stays 1 |
| boundary | send queue exactly 32 | stays 1 |
| boundary | send queue just above 32 | 2 |
| boundary | reply queue exactly 256 | stays 1 |
| boundary | reply queue just above 256 | 2 |
| boundary | 3 addresses, 1 socket, pressure | stays 1 |
| boundary | 4 addresses, 1 socket, pressure | 2 |
| boundary | already at the maximum, pressure | stays 4 |
| boundary | rate exactly half of that at growth, for 10 s | stays |
| boundary | low rate for one sample less than 10 s | stays |
| corner | maximum 3, at 2 sockets, pressure | 3 |
| corner | low rate for 9 s, one busy sample, low again | stays; the 10 s start again |
| corner | rate swings between 60 and 100 % for 100 samples | count never changes |
| corner | growth failed 59 s ago, pressure | stays |
| corner | growth failed 60 s ago, pressure | grows |
| corner | sample over a zero-length interval | stays, no division by zero |
| corner | no Pings active, 4 sockets, for 20 s | 1 |
| positive | grown by chance: short queues for 30 s, at the same rate | 1 |
| positive | the same from 4 sockets, for a minute | 1 |
| negative | the packets to be sent would be too many for 1 socket | stays 2 |
| negative | the replies would be too many for 1 socket | stays 2 |
| boundary | short queues for one sample less than 30 s | stays 2 |
| boundary | queues of exactly half the limits on 1 socket | 1 |
| corner | some long queues, but short on average | 1 |
| corner | that was wrong: the next try is after 60 s, not sooner | 2 |
| corner | and then it comes | 1 |
| corner | pressure long after a try does not make the next one later | 1 |
| boundary | after 6 wrong tries, the next is after 16 minutes | 2 |
| corner | it never waits longer than that | 1 |
| corner | another load starts from 30 s again | 1 |

`TestPolicyName`: the name set when linking.

| kind | description | expected |
|---|---|---|
| positive | `queue`, `standing`, `climb` | accepted |
| corner | none | `queue` |
| negative | `foo` | `New` fails |
| boundary | `Queue` | `New` fails |

`TestTrial`: the schedule of tries with fewer sockets.

| kind | description | expected |
|---|---|---|
| positive | the first | after 30 s |
| positive | the last one was wrong | after 60 s |
| negative | it was right; a growth without a try before it | the wait stays 30 s |
| boundary | grown again just before 10 s; at 10 s | 60 s; 30 s |
| boundary | 5 wrong ones | 16 minutes |
| corner | 6 or 100 wrong ones | 16 minutes |
| corner | two growths after one try | count once |
| corner | another load | 30 s again |

`TestPolicies`: every policy in the real governor, in synctest's time, over a model: a
socket sends 110k a second, and what is offered beyond that waits.

| kind | description | expected |
|---|---|---|
| positive | closed loop, 1,000 targets | 4 at the end |
| positive | S1: 25k a second in bunches, a burst from 30 to 60 s | up within 2 s, 1 at the end, at most 6 changes |
| negative | 25k a second in bunches for 5 minutes | 1 at the end, at most 4 changes; climb 8, as it tries after 1, 30, 60 and 120 s |
| negative | one target, closed loop | always 1 |
| boundary | 105k a second, just below one socket | the same |
| corner | S2: a burst every other 10 s | at most 18 changes |
| corner | no socket can be opened | stays 1; one warning a minute |
| corner | a burst after a minute without Pings | up within 2 s |

`TestStandingSample`: the standing queues over 25 slots of 10 ms.

| kind | description | expected |
|---|---|---|
| positive | 20 packets, or 200 replies, waiting all the time | 20; 200 |
| positive | 20 packets over 2 sockets | 10 per socket |
| positive | packets and replies through the engine, in a batch and one by one | their waits |
| negative | 60 wait for 8 ms of every 40, as in S1 | 0 |
| negative | replies without a kernel timestamp | reply queue 0 |
| boundary | nothing in 2 slots; in 3 slots | the queue; 0 |
| corner | no packets; sampled twice with nothing between | 0 |
| corner | old slots in the ring, from 1 s or exactly 320 ms ago | ignored |
| corner | a wait of 500 ms ends in one slot | does not raise it |
| corner | replies read before the latest slot began | count in that slot |

`TestStandingPolicy`: the rows of `TestQueuePolicy` that depend on the limits, 8 to
send and 64 to read, and

| kind | description | expected |
|---|---|---|
| negative | a mean queue of 64 that does not stand | stays 1 |

`TestClimbPolicy`: a try takes 5 samples, the one with the change in it and a second
to measure.

| kind | description | expected |
|---|---|---|
| positive | the rate doubles with each doubling | 4 |
| positive | it rises to 2 sockets, not beyond | 2 |
| positive | the load falls to a tenth, or ends, at 4 sockets | 1 |
| negative | the rate stays the same, or falls with more sockets | back to 1 after the try |
| negative | fewer than 1,000 replies a second; none at all | no try |
| boundary | a gain of exactly 5 %; just below | kept; undone |
| boundary | with fewer, a loss of just below 2 %; exactly 2 % | kept; undone |
| boundary | at the maximum | only fewer are tried |
| boundary | 3 addresses; 4 addresses | no try; 2, and no try of 4 |
| corner | the maximum is 3 | 3 |
| corner | the rate swings by 3 % for 100 samples | no growth is kept |
| corner | the load doubles during a try | the try is void; the next a second later |
| corner | 6 or 7 wrong tries | the next after 16 minutes, never later |
| corner | another load after wrong tries | climbed at once |
| corner | 59 s after a failed open; 60 s | no try; a try |
| corner | a sample over no time | nothing changes |

`TestSampleRaces`: every policy decides on samples taken while 8 Pings send and move
between shards; the samples hold every packet once.

`TestPressureSample`: In an interval of 250 ms.

| kind | description | expected |
|---|---|---|
| positive | 100 packets waiting 10 ms each in 250 ms, 1 socket | send queue 4 |
| positive | same, over 2 sockets | send queue 2 |
| positive | a batch of 32 replies, each 1 ms late | 32 ms added to the reply sum |
| negative | replies without a kernel timestamp | reply queue 0 |
| boundary | no packets in the interval | both 0 |
| corner | sampled twice with nothing between | second sample 0 |
| corner | wait longer than the interval | counted once, in full |
| corner | write fails | its wait is still counted |

`TestWithAutoSockets`

| kind | description | expected |
|---|---|---|
| positive | maximum 4 | accepted, starts at 1 |
| boundary | maximum 1 | accepted, never grows |
| boundary | maximum 64 | accepted |
| boundary | maximum 65 | error |
| negative | maximum 0 | error |
| negative | maximum -1 | error |
| corner | `WithSockets(2)`, then `WithAutoSockets(4)` | adaptive |
| corner | `WithAutoSockets(4)`, then `WithSockets(2)` | fixed 2 |
| corner | maximum 64 with GOMAXPROCS 2 | grows to 2 at most |
| corner | fake-success mode | no governor, works as before |

`TestGrow`: Real sockets; opens fail through the `listenPacket` hook.

| kind | description | expected |
|---|---|---|
| positive | 1 to 2, both families | 2 sockets each, receivers running on each |
| positive | IPv6 unavailable since Start | IPv4 grows alone |
| negative | every new open fails | count stays 1, one log line, Pings still work |
| boundary | the last open of the step fails | the step's other sockets closed, count unchanged |
| corner | grow, shrink, grow again | no socket opened the second time |
| corner | context canceled just before publishing | new sockets closed, no receiver started |

`TestPingMoves`: A Ping that changes shard between two packets.

| kind | description | expected |
|---|---|---|
| positive | count goes from 1 to 4 between packets | next packet uses the new socket; every packet answered |
| positive | count goes from 4 to 1 | same, back on socket 0 |
| negative | count changes, but the address keeps its index | no move |
| boundary | count changes after the last packet | no move; both shards end empty |
| corner | two Pings to one address, only one has moved | both get their own replies |
| corner | duplicate reply on the old socket after the move | ignored, not counted as a success |
| corner | engine closed during the move | Ping returns the closed error; active counts are 0 |

`TestGovernor`: the governor over a made-up load, in synctest's time.

| kind | description | expected |
|---|---|---|
| positive | a light load, a heavy one, and a light one again | 4 sockets within 2 s; 1 again about 20 s after the load |
| positive | a heavy load after no Pings at all | 4 sockets within 2 s |
| negative | a light load for a minute | stays 1 |
| boundary | a burst of 200 ms | stays 1 |
| corner | no socket can be opened | stays 1; one warning a minute |
| corner | opening works again | grows at the next try |

`TestGrowLoopback`, `TestCloseDuringGrow` (real sockets; skipped without
permission) and `TestMoveRaces`

| kind | description | expected |
|---|---|---|
| positive | 1 to 4 to 1 during 50 targets × 100 packets | 5,000 successes, 0 rejected |
| corner | the number changes 40 times during that | the same |
| corner | `Close` during growth, 200 times | returns; no socket or goroutine left |
| positive | 200 Pings while the number changes every millisecond | all answered; every shard empty |
| corner | `Close` during those moves | the Pings return an error; every shard empty |

`TestHotPathAllocs` has rows for a packet with adaptive sockets and for the
governor's sample: 0 allocations.

**Mutation checks.** Each makes a test fail: a move that does not leave the old
shard, or not count down there; growth that publishes the number before the
sockets, leaks sockets on failure or ignores the context; a policy without the
reply queue, the two samples, the wait after a failure, or a longer wait after a
wrong try; a governor that does not tell it of a failure; the shortest or the fourth shortest slot;
slots without their number, or a wait in the wrong one; climbing that keeps every
growth, ignores another load, counts packets sent, measures the change itself or never
waits longer; replies to unknown
requests left out of the reply queue.

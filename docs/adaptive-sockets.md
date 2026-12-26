# Adaptive sockets

`WithAutoSockets(max)` lets the engine choose how many sockets per address family
it sends from. It is the default, with a maximum of 4. `WithSockets(n)` keeps its
meaning: exactly n.

[adaptive-sockets-design.md](adaptive-sockets-design.md) compares this with other
approaches, and their history. The [experiment](experiments/auto-sockets.md) that
chose this policy has its numbers, and where it falls short of the best fixed number.

## Why

One socket is the limit of a busy engine: 140k packets a second with delayed
replies, against 288k with four. A quiet engine pays for sockets it does not
need: 2.6 % more CPU per packet with 2 sockets, 7 % with 4 and 12 % with 8 at
50k a second. No fixed number suits every load.

## How it works

The code is in `governor.go`, which measures and changes, `policy.go`, which
decides, and `buffers.go`, which looks at the receive buffers.

**Measuring.** Two *standing queues*: packets that wait to be sent, and replies that
wait to be read, all the time. A queue that only absorbs a bunch drains again, and
does not count.

- A packet to be sent waits from the start of its turn in `Ping` to the end of its
  write. It is counted at the Ping's next turn.
- A reply waits from the kernel's receive timestamp to the read, also one whose
  request has timed out already. Without timestamps that is 0, and only the packets to
  be sent count.

Each shard sums the waits in slots of 10 ms, under locks that a packet takes anyway: no
more atomics, and no more clock reads. A slot's sum divided by 10 ms is its mean queue
(Little's law). The standing queue is the third shortest of the 25 slots of a sample, so
that two slots in which the process was held up do not hide a queue. The code is in
`standing.go`.

Both queues are needed. In the recorded runs with one socket, 1,000 targets in a closed
loop had 1,087 packets waiting to be sent and 4 replies waiting; 60,000 targets with
delayed replies had 3 to 10 to be sent and about 10,000 replies waiting.

**Deciding.** The policy gets a sample every 250 ms, or every second while no Ping is
active, and returns the number of sockets:

- It doubles the sockets when more than 8 packets per socket stand to be sent, or more
  than 64 replies to be read, on two samples in a row, up to `max` or GOMAXPROCS. There
  must be at least 2 active addresses per socket afterwards, as an address uses one
  socket.
- It undoes the last growth when the packet rate has been below half of the rate at
  that growth for 10 s. The gap between the two rules prevents flapping. A growth by a full
  buffer (below) comes before a sample has seen the load that caused it, so it takes the rate
  of the second sample after it, the first whole one, if that is higher.
- It also undoes the last growth when the queues have been short for 30 s: at most half
  of those limits on the sockets before the growth, on average. Short queues may also be
  what the growth achieved, so this is a try: if the engine has to grow again within
  10 s, the next try waits twice as long, up to 16 minutes. There is no try if a receive
  buffer was more than 1/16 full in those 30 s.
- It goes back at once, without waiting for a sample, if a receive buffer gets more than a
  quarter full, or drops anything, while fewer sockets are in use than there were. If the
  step down was the last change, that counts as a wrong try.
- Beyond the number there was, it doubles the sockets at once if a buffer is more than a
  quarter full with at least 1 MiB in it, or drops anything. The next such growth waits
  until a look has seen all buffers at a quarter or less without drops, or for 1 s: the
  backlog from before a growth is still there after it.
- If a socket cannot be opened it logs that, and tries again after a minute.

**Watching the receive buffers.** Replies can come in pulses that fill a buffer in less than
a second and are gone again: the standing queue ignores them, as it was made to. So the
governor also asks the kernel how full each socket's buffer is and what it dropped
(`getsockopt` with `SO_MEMINFO`):

- every 10 ms while 2 or more sockets are in use but fewer than `max`, and in the 10 s after
  a step down, if Pings are active and the buffers can be read;
- otherwise with each sample;
- only of the sockets in use: late replies on another one say nothing about these.

A look takes about 0.5 µs per socket and allocates nothing. A buffer took at least 60 ms
from a quarter full to the first drop
([calibration](experiments/shrink-loss-calibration.md)), and since then no try has lost a
reply ([experiment](experiments/shrink-loss.md)).

The 1 MiB is for small buffers. Linux's default of 212,992 bytes holds about 90 replies: a
quarter of it is a normal bunch, and the rest can fill in about 1 ms, so no look comes in
time. There only a drop says that the sockets are too few, and some replies are lost before
the engine grows ([calibration](experiments/grow-by-fill-calibration.md),
[experiment](experiments/grow-by-fill.md)). To go back to
sockets that are open costs nothing, so a quarter is enough for that.

This needs Linux 4.12. Elsewhere the fill is not known and counts as empty: a try that is
wrong, or pulses, can then overflow a buffer and lose some replies. The same holds if the sockets
cannot be read.

**Slow sends.** A burst that meets 1 socket has pings time out within 0.1 s, long before two
samples have passed, and it need not fill any buffer. So a Ping whose packet waited longer
than 40 ms to be sent wakes the governor (`slow_sends.go`):

- The governor then looks every 10 ms until a look finds no such packet. After 3 looks in a
  row that did, it doubles the sockets, or goes back to those that are open. One look is not
  enough: a process that was held up has many slow sends at once, and that is no queue.
- What waited for the old socket still comes late after a growth. So slow sends count again
  only when a look has found none, or after 1 s. Full buffers have a time of their own.
- It costs a comparison a packet, and a light load wakes nothing. With the most sockets in
  use the governor is not woken either. It works without `SO_MEMINFO`.

Both numbers are from a [calibration](experiments/slow-sends-calibration.md).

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

`TestPolicy`: Pure; the maximum is 4 unless stated. Queues are per socket.

| kind | description | expected |
|---|---|---|
| positive | 1,087 stand to be sent for 2 samples, 1 socket, 1,000 addresses | 2 |
| positive | 10,000 replies stand, 5 packets to be sent, for 2 samples | 2 |
| positive | the pressure lasts 4 samples | 4 |
| positive | 4 sockets, rate below half for 10 s | 2 |
| positive | grown by chance: short queues for 30 s, at the same rate | 1 |
| positive | the same from 4 sockets, for a minute | 1 |
| negative | 7 to be sent and 60 replies: short queues of both kinds | stays 1 |
| negative | one sample of pressure, then none | stays 1 |
| negative | pressure from a single address | stays 1 |
| negative | the packets to be sent, or the replies, would be too many for 1 socket | stays 2 |
| boundary | exactly 8 to be sent; just above | stays 1; 2 |
| boundary | exactly 64 replies; just above | stays 1; 2 |
| boundary | 3 addresses; 4 addresses | stays 1; 2 |
| boundary | already at the maximum; the maximum is 1 | stays |
| boundary | from 1 to 64, the most there can be | 64 after 6 changes |
| boundary | rate exactly half of that at growth for 10 s; lower for one sample less | stays |
| boundary | short queues for one sample less than 30 s | stays 2 |
| boundary | queues of exactly half the limits on 1 socket | 1 |
| boundary | after 6 wrong tries, the next is after 16 minutes | 2 |
| corner | it never waits longer than that | 1 |
| corner | the maximum is 3; and then the load ends | 3; 2 |
| corner | low rate for 9 s, one busy sample, low again | stays; the 10 s start again |
| corner | rate swings between 60 and 100 % for 100 samples | never changes |
| corner | growth failed 59 s ago; 60 s ago | stays; grows |
| corner | samples over no time, or a negative one | stays, no division by zero |
| corner | no Pings active, 4 sockets, for 20 s | 1 |
| corner | some longer queues, but short on average | 1 |
| corner | that was wrong: the next try is after 60 s, not sooner | 2; 1 |
| corner | pressure long after a try does not make the next one later | 1 |
| corner | another load starts from 30 s again | 1 |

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

`TestPolicyLoads`: the policy in the real governor, in synctest's time, over a model: a
socket sends 110k a second, and what is offered beyond that waits.

| kind | description | expected |
|---|---|---|
| positive | closed loop, 1,000 targets | 4 at the end |
| positive | S1: 25k a second in bunches, a burst from 30 to 60 s | up within 2 s, 1 at the end, at most 6 changes |
| negative | 25k a second in bunches for 5 minutes | 1 at the end, at most 4 changes |
| negative | one target, closed loop | always 1 |
| boundary | 105k a second, just below one socket | the same |
| corner | S2: a burst every other 10 s | at most 18 changes |
| corner | no socket can be opened | stays 1; one warning a minute |
| corner | a burst after a minute without Pings | up within 2 s |

The model also has a receive buffer per socket that can overflow:

| kind | description | expected |
|---|---|---|
| positive | 100k a second on 2 sockets by chance, pulses that overflow 1 socket but not 2, for 10 minutes | stays 2, nothing lost |
| positive | the pulses begin when 1 socket is in use again | back to 2, nothing lost |
| negative | the pulses are small enough for 1 socket | 1 at the end |
| corner | each look at the buffers comes 30 ms late | back to 2, nothing lost |
| positive | pulses that fill 2 buffers to 40 %, then some that overflow 2 but not 4, for 10 minutes | 4, nothing lost |
| negative | pulses that fill 2 buffers to 20 % | stays 2 |
| corner | the growing pulses, and each look comes 30 ms late | 4, nothing lost |
| corner | S1 with pulses in the burst only | 1 at the end, at most 6 changes |
| corner | S1, the burst begins with a pulse | the same |

`TestPolicyBuffers`: what the fill of the receive buffers changes; the maximum is 4.

| kind | description | expected |
|---|---|---|
| positive | buffers 1 % full for 30 s | 1 |
| positive | back from a try | 2; the next after 60 s, not sooner |
| positive | back after the rate had fallen, from 4 to 2 | 4 |
| negative | one sample with a buffer 10 % full | stays 2 |
| negative | a rate that falls is no try, and the buffers do not matter | 2 |
| boundary | exactly 1/16 full; just above | 1; stays 2 |
| boundary | 30 s after a full buffer; one sample less | 1; stays 2 |
| corner | back after each of 6 tries | the next after 16 minutes |
| corner | back when no sockets were given up, or there never was more than one | no change |
| corner | back twice after one try | counts once |
| corner | two tries, and back twice | 4; only the last was wrong |
| corner | back after a growth that failed | goes back: those sockets are open |
| corner | a growth that failed gave nothing up | no change |

`TestPolicyOverfull`: when full buffers make it grow; the maximum is 4, and the queues are
short.

| kind | description | expected |
|---|---|---|
| positive | 1 socket; 2 sockets, settled | 2; 4 |
| positive | a drop, from a small buffer | 2 |
| positive | calm for 30 s after it; that was wrong | a try of 2; 4, the next after 60 s |
| negative | again before it settled | stays 2 |
| negative | a single active address; a small buffer without a drop | stays 1 |
| boundary | exactly a quarter; exactly 1 MiB | stays 1; 2 |
| boundary | 7 addresses for 4 sockets; 8 | stays 2; 4 |
| boundary | a sample less than 1 s after a growth; 1 s | stays 2; 4 |
| boundary | at the maximum; the maximum is 1 | stays |
| corner | the maximum is 3 | 3 |
| corner | less than a minute after a growth failed; a minute | stays 1; 2 |
| corner | back from 1 to 2, and still too full; settled, and the next pulse | stays 2; 4 |
| corner | back in a small buffer without a drop | 2: that needs no 1 MiB |
| corner | the standing queue grows before it settled | 4: that rule does not wait |
| corner | then the rate falls below half for 10 s | 2 |

`TestPolicyGrowthRate` (in `policy_cycles_internal_test.go`, as the next one): the rate that a
growth by fill gets. The light load is 25k a second, the burst 250k; the maximum is 4.

| kind | description | expected |
|---|---|---|
| positive | a burst, then the light load for 10 s | 1 |
| positive | 1 to 2 to 4 within one sample, a burst, then the light load for 20 s | 1 |
| positive | back from 2 to 4 at the light load, a burst, then the light load for 10 s | 2 |
| negative | the rate stays the same for 29 s | stays 2 |
| negative | grown by the standing queue at 100k, then 250k, then 60k for 10 s | stays 2: rate not corrected |
| boundary | exactly half of the second sample for 10 s; just below | stays 2; 1 |
| boundary | the light load for one sample less than 10 s | stays 2 |
| boundary | the burst ends in the first sample | the rate stays that of the light load |
| corner | the first sample was only partly after it | the second counts |
| corner | the samples after the second are higher | only the second counts |
| corner | the second sample is lower; nothing is sent after it | the rate stays |
| corner | undone before its second sample | the other growth keeps its rate |
| corner | the sockets could not be opened | 1, nothing to correct |
| corner | a peak of 500 ms, then a steady 100k for 10 s; and the next pulse | 1; 2 |

`TestPolicyCycles`: cycles of a burst and the light load, in the model of `TestPolicyLoads`.
Each burst begins with a pulse of replies unless stated. Nothing may be dropped, and each
burst must bring it up within 2 s, and to 4 within 5 s.

| kind | description | expected |
|---|---|---|
| positive | 3, or 20, cycles of 60 / 60 s; without the pulse | at 1 within 25 s, at most 6 changes a cycle |
| negative | no burst for 10 minutes | stays 1 |
| boundary | a light load of 25 s; of 15 s | back at 1; at 2 |
| corner | 30 cycles of 10 / 10 s | at most 4 changes a cycle |
| corner | 3 cycles of 300 / 300 s | at 1 within 25 s, at most 10 changes a cycle |
| corner | no Pings between the bursts; each look comes 30 ms late | as the first row |

Both have rows with 10,000 targets, where packets wait too long to be sent, as in the lab:

| kind | description | expected |
|---|---|---|
| positive | S1; 20 cycles of 60 / 60 s | 2 within 0.1 s of each burst, 1 at the end, at most 6 changes |
| negative | 25k a second in bunches, for 5 minutes | always 1 |
| boundary | 105k a second, just below one socket | at most 4 changes |
| corner | nothing is sent for 50 ms every 10 s | always 1 |
| corner | cycles with no Pings between the bursts | 2 within 0.1 s of each burst |

The next three are in `slow_sends_internal_test.go`.

`TestPolicySlowSends`: N is the number of looks needed; the maximum is 4.

| kind | description | expected |
|---|---|---|
| positive | 1 socket; 2 sockets, settled | 2; 4 |
| positive | after a try with 1 of 2 | back to 2, the next try after 60 s; also with 1 address |
| positive | a burst, then the light load for 10 s | 1: the growth has the rate of the burst |
| negative | N-1 looks, then none; never slow for 10 minutes; a single address | stays 1 |
| boundary | N-1 looks; 3 addresses; 4 addresses | stays 1; stays 1; 2 |
| boundary | 4 sockets already; the maximum is 1 | no change |
| boundary | slow all the time, just before 1 s after a growth; after it | stays 2; 4 |
| corner | slow and calm in turns | stays 1 |
| corner | a full buffer while slow sends settle; empty buffers | 4; stays 2 |
| corner | a full buffer and slow sends at once, in both orders | 2 |
| corner | the sockets could not be opened, 59 s ago; 60 s ago | stays 1; 2 |
| corner | the maximum is 3 | 3 |
| corner | looks from before a growth by the queue | do not count |

`TestSlowSends`: which writes tell the governor.

| kind | description | expected |
|---|---|---|
| positive | longer than the limit | told |
| negative | 1 ms | not |
| boundary | exactly the limit; 1 ns more | not; told |
| corner | 1,000 of them and nobody listens; a signal that was not taken | one signal, nothing blocks |
| corner | the write fails; a stale error, and two writes that are too long together | told |

`TestGovernorWakes` and `TestSampleWhenWoken`: the governor, in synctest's time.

| kind | description | expected |
|---|---|---|
| positive | slow sends 10 ms after a sample; 2 ms before one; the first after a minute without Pings | 2 within N+1 looks |
| positive | a signal 100 ms before a sample; 1 ms | the sample is on time |
| negative | no slow sends for 10 s; the process was held up once | 1; looks only with the samples |
| boundary | slow for one look too few, not counting the wake-up; the same just before a sample | stays 1 |
| boundary | slow all the time, with the most sockets | looks only with the samples |
| corner | no socket can be opened | 100 looks a second, one warning a minute |
| corner | `Close` with the signal; at the look after it | no goroutine left |

`TestScaleCycles` (in `scale_internal_test.go`): the same with real sockets on loopback, and
the engine's own governor. It needs an idle machine, and is off by default:

```sh
go test -run TestScaleCycles -scale-cycles=1 .                # one cycle, 40 s
go test -run TestScaleCycles -scale-cycles=90 -timeout=2h .   # an hour
```

`-scale-on` (15 s) and `-scale-off` (25 s) set the lengths of the burst and the light load.
For cycles over the network see [scale-cycles](experiments/scale-cycles.md).

| kind | description | expected |
|---|---|---|
| positive | 64 targets in the bursts, 1 between them | more than 1 in each burst, then 1; all answered |
| negative | 1 target all the time | stays 1 |
| corner | `Close` in a burst | returns; no goroutine left |

`TestWatch` (in `buffers_internal_test.go`, as the next six): when the governor goes back,
in synctest's time, with made-up buffers. The time is from the event.

| kind | description | expected |
|---|---|---|
| positive | 30 % full, 1 s into the try | 2 within 10 ms |
| positive | 5 drops between two looks, and empty again | 2 within 10 ms |
| positive | only the IPv6 socket fills | 2 within 10 ms |
| negative | 5 % full; drops from before the step | stays 1 |
| negative | the socket that is not in use fills with late replies | stays 1 |
| boundary | exactly a quarter full; just above | stays 1; 2 within 10 ms |
| boundary | just before the end of the 10 s; 11 s after the step | 2 within 10 ms; within 250 ms |
| corner | the drops wrap at 32 bits; more in the buffer than its size | 2 within 10 ms |
| corner | the buffers cannot be read any more; a size of 0 | stays 1 |
| corner | no Ping active | 2 within 1 s |

`TestWatchGrows`: when the governor goes beyond the sockets there were, in the same way.

| kind | description | expected |
|---|---|---|
| positive | 2 of 4 sockets, 30 % full with 8 MB | 4 within 10 ms |
| positive | 1 socket that was never left, the same | 2 within 250 ms |
| positive | a small buffer drops 5; only the IPv6 buffer fills | 4 within 10 ms |
| positive | only the socket fills that a growth has opened, by the queue or by fill | 4 |
| negative | a small buffer 90 % full without a drop; 5 % full with 1.3 MB | stays 2 |
| boundary | exactly a quarter full; just above | stays 2; 4 |
| boundary | 1 byte less than 1 MiB; 1 MiB | stays 2; 4 |
| corner | one pulse, read within 600 ms, from 1 socket; the next one, 2 s later | 2; 4 |
| corner | no socket can be opened | stays 2; one warning a minute |
| corner | the buffers cannot be read | stays 2 |

`TestWatchLooks`: how often it looks.

| kind | description | expected |
|---|---|---|
| positive | the first 10 s of a try | every 10 ms |
| positive | 2 of 4 sockets | every 10 ms |
| negative | never more than 1 socket | with each sample |
| negative | the most sockets there may be | with each sample |
| boundary | just before the 10 s are over; after them, back at 1 socket | every 10 ms; with each sample |
| corner | no Ping active, in a try or with 2 of 4 sockets | once a second |
| corner | 2 of 4 sockets that cannot be read | with each sample |
| corner | a buffer that is fuller only between the samples | prevents a try |

`TestBufferLook`: the states of several sockets.

| kind | description | expected |
|---|---|---|
| positive | two sockets | the fullest and its bytes; the sum of the drops |
| negative | drops from before the first look, or counted already; a socket not in use | 0 |
| boundary | no sockets; exactly full | 0; 1 |
| corner | more than its size; the drops wrap; one cannot be read | 1; counted right; the other one |
| corner | none can be read | not known |
| corner | a small buffer is the fuller one, a large one has more in it | the fill of one, the bytes of the other |

`TestSocketBufferReader`: real sockets on loopback, skipped without permission.

| kind | description | expected |
|---|---|---|
| positive | 10 unread replies | used, no drops |
| positive | more replies than the buffer holds | nearly full, drops |
| negative | nothing received | empty |
| boundary | all replies read | empty, the drops stay |
| corner | IPv6; a closed socket | the same; not known |

`TestWatchRaces` and `TestCloseDuringWatch`

| kind | description | expected |
|---|---|---|
| positive | 200 Pings while it goes back, or grows, at least 20 times; or in bursts, so that it also steps down | all answered |
| corner | `Close` meanwhile | the Pings return an error |
| corner | `Close` between two looks; at the time of one | returns at once, no goroutine left |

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

`TestSampleRaces`: the policy decides on samples taken while 8 Pings send and move
between shards; the samples hold every packet once.

`TestPressureSample`: what the engine counts.

| kind | description | expected |
|---|---|---|
| positive | 100 packets wait 10 ms each, with 1 socket or 2 | 1 s to be sent, 100 packets |
| positive | 32 replies, each read 1 ms late, in a batch or one by one | 32 ms to be read |
| negative | replies without a kernel timestamp, to known or unknown requests | 0 |
| boundary | no packets | 0 |
| corner | sampled before | 0 packets |
| corner | a wait longer than the interval | counted once, in full, when it ends |
| corner | the write fails | its waits are still counted |
| corner | replies read after their requests timed out | counted |

`TestWithAutoSockets`

| kind | description | expected |
|---|---|---|
| positive | no option | adaptive, maximum 4 |
| boundary | no option, GOMAXPROCS 3; 1 | maximum 3; 1 |
| negative | `WithSockets(1)` | fixed 1 |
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
| corner | `Close` during growth, 200 times, also by fill | returns; no socket or goroutine left |
| positive | 200 Pings while the number changes every millisecond | all answered; every shard empty |
| corner | `Close` during those moves | the Pings return an error; every shard empty |

`TestHotPathAllocs` has rows for a packet with adaptive sockets and for the
governor's sample and its look at the buffers: 0 allocations.

**Mutation checks.** Each makes a test fail: a move that does not leave the old
shard, or not count down there; growth that publishes the number before the
sockets, leaks sockets on failure or ignores the context; a policy without the
reply queue, the two samples, the wait after a failure, the number of addresses, either
way to shrink, or a longer wait after a wrong try; a governor that does not tell it of a
failure; the shortest or the fourth shortest slot; slots without their number, or a wait
in the wrong one; replies to unknown requests left out; another default.

And for the receive buffers: the fill, the drops or one family ignored; drops from before
the step, or sockets not in use, counted; going back not taken as a wrong try, or always; no
check before a try, or one that does not start the calm time again; a watch that never ends,
is always on, goes on without Pings or is not fast; a fill seen only between the samples
lost; `>=` for `>` at either limit. For growing by fill: the 1 MiB or the drops ignored; no
settling, or one that ends only by time or only by a look; no wait after a failure, or the
addresses not checked; fast looks at the maximum, with 1 socket, or
where the buffers cannot be read, or none with 2 of 4; no gauge for the first socket or for
new ones; the 1 MiB asked for when going back. For the rate of such a growth: not corrected;
only the last growth corrected; the first sample taken, or every one; the lower rate taken;
growth by the standing queue corrected too, or going back not. For slow sends: one look is
enough; no settling, or one for them and the buffers together; no going back; the rate not
corrected; the active addresses of the last sample; a wake-up at the maximum, or while it
looks anyway; a wake-up that is forgotten, or counts as a look; a flag or a signal that is not
taken back; a signal that blocks.

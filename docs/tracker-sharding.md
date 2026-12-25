# Sharding the tracker

**Status (2026-12-24): steps 0 to 3 are built and step 4 is ready to run.
Whether the shards stay depends on step 4.** Candidate 12 in
[engine-load.md](./engine-load.md#optimisation-candidates), and what
[several sockets per family](./experiments/sockets.md) led to.

## Why

One lock, `e.mu`, guards the tracker of outstanding requests. With several
sockets it is what limits the engine. A1-1k on hp1, engine `5a1332c`:

- With 4 sockets the receivers spend about 90 % of their time waiting for it,
  and about 29 % of the CPU is idle.
- 8 sockets send only 2 % more than 4.
- Replies wait in the sockets instead: about 65 ms of A1-10k's 100 ms timeout.

The CPU profile of `s4-prof` shows what is done while the lock is held, in 20 s
at about 210k requests a second:

| where | CPU, s | mostly |
|---|---|---|
| `sendPacket` | 3.5 | `queue.push` 1.47, `freeSeq` 0.89, filling in the entry 0.60, `time.Now` 0.28, nonce 0.15 |
| `handleBatch` | 4.8 | `queue.remove` 1.77, `queue.get` 1.38, `replyMatches` 0.68, computing the result about 0.8 |
| `finishPing`, `registerPing`, `isStarted` | 0.3 | |
| **total** | **8.6** | the lock is held about 43 % of the time, 2 µs a request |

Taking and releasing it costs another 6.8 s in `sendPacket` and `handleBatch`,
mostly putting goroutines to sleep and waking them. So there are two things to
do: hold it for less time (step 2), and have more than one (step 3).

## Step 0: fix short timeouts behind long ones

Found while reading the code for this plan; it is in the engine today. **A Ping
with a 10 ms timeout that starts while one with a 10 s timeout is outstanding
returns after 10 s.** A throwaway `synctest` test showed it.

The expirer sleeps until the soonest expiry it saw, and nothing wakes it when a
sooner one is pushed. The README promises the opposite (`PingTimeout`, "a 10ms
LAN host and an hours-away link").

The fix:

- Under the lock, the expirer records the expiry it is about to sleep until
  (`sleepUntil`).
- A push whose expiry is before `sleepUntil` signals a `wake` channel of
  capacity 1, without blocking. The expirer then looks at the queue again
  instead of expiring anything.
- With one timeout for all Pings every push is later than `sleepUntil`, so the
  usual path costs one comparison and no wake-up.

It goes first and in its own commit, because each shard gets a copy of this
logic, and because it is worth having whatever happens to the rest.

## Step 1: benchmarks

Written before any optimisation, so that there is a "before".

| benchmark | measures | variants |
|---|---|---|
| `BenchmarkSendRegister` (exists) | registering one request, no contention: about 221 ns on the dev machine | backends |
| `BenchmarkHandleReply` (exists) | matching one reply: about 274 ns | payloads |
| `BenchmarkHandleBatch` (new) | matching a batch, ns per reply | batch 1, 8, 32; all from one shard |
| `BenchmarkTrackerContention` (new) | `RunParallel` goroutines that register a request and resolve it: the lock under load | shards 1, 2, 4, 8, 16, 64 × `-cpu 1,2,4,8` |
| `BenchmarkPingShort` (new) | a whole Ping of 1 packet, fake success: the cost per Ping | sequential, parallel |
| `BenchmarkExpirerWake` (new) | a push while the expirer sleeps | later expiry (no wake-up), sooner expiry (wake-up) |

All report allocations. The shard variants of the contention benchmark come
with step 3; until then it has one. Compared with `nix run .#bench-stat`, count
10, on the same machine. The development machine has 24 threads and hp1 has 8,
so the benchmarks choose between variants, and only hp1 decides whether
something is kept.

## Step 2: low-hanging fruit

One commit each, in this order. Each is kept only if its benchmark improves by
at least 5 % (p < 0.05) and no other gets worse; otherwise it is dropped, and
the table says so. They help with one socket too, which is what most users run.

| # | change | now | benchmark |
|---|---|---|---|
| a | **Look up once.** `tryPush(p) bool` replaces `freeSeq`'s `get` followed by `push`. `removeEntry(p)` replaces `get` followed by `remove` by key: the entry already knows its place in the queue. All six backends get both | 5.5 s of the 8.6 s under the lock is tracker calls | SendRegister, HandleBatch, Tracker |
| b | **Prepare the entry before the lock.** `time.Now()` and filling in `pending[i]` need no lock: the entry belongs to the Ping until it is pushed. The nonce stays under it, since its generator is shared | 0.9 s under the lock | SendRegister, TrackerContention |
| c | **Compute the result after the lock.** Once an entry is removed nobody else resolves it, so the RTT, the delays and the `pingSuccess` can wait until after the unlock | about 0.8 s under the lock | HandleBatch |
| d | **One result channel per Ping.** `success` and `failed` become one channel of 3, whatever the count; `context.AfterFunc` puts the cancellation in it too. A plain receive replaces a `select` over three | `selectgo` is 11 % of all CPU in that profile, though more than half of that may be the block profiler's own cost. The two channels are 28 % of a Ping's bytes | PingShort, EngineFleet |
| e | **`started` as an `atomic.Bool`** | every Ping takes the lock once just to read it | PingShort |

Results, on hp1 with `bench/load/microbench.sh` (10 runs of each, 8 threads):

| # | kept | default backend (`dary`) | other backends | got worse |
|---|---|---|---|---|
| a | yes | SendRegister -27 %, HandleReply -10 %, HandleBatch -3 to -5 %, PingShort -2 % (sequential) and -8 % (parallel), ExpirerWake -12 to -14 %, Tracker (N=1000) -8 to -13 % | SendRegister -6 to -26 %, Tracker -11 to +1 % | Tracker/uniform/radix by 1.3 %. Two equal builds differed by up to 3 %, so this counts as noise |
| b | **no** | PingShort parallel -5 % | | TrackerContention +13 % at 4 threads and +26 % at 8; SendRegister about +3 % on five of the six |
| c | **no** | HandleBatch -6 to -9 %, HandleReply -1 to -2 %, ExpirerWake -4 to -5 % | | TrackerContention +9 % at 4 threads and +10 % at 8 |
| d | yes, see below | PingShort -16 % (sequential) and -13 % (parallel), HandleBatch -6 to -7 %, EngineFleet with 1,000 targets -12 %, a quarter fewer bytes a Ping | | EngineFleet with 100 targets +7 %; TrackerContention +4 % at 4 threads, none at 1 or 8; SendRegister/wheel +4 % |
| e | not by itself | PingShort parallel -2 % | | TrackerContention +4 % at 8 threads. The shards need it, so it is part of step 3 |
| f | yes | `socketIndex` 43 ns → 12 ns (IPv4), 21 ns (IPv6). Not in the plan: found when the shards made it run for every reply | | |

The SendRegister, HandleReply and Tracker benchmarks also time the entry's
removal or its push, as their setup. In (a) that setup uses the new calls too,
so part of their gain is there and not in the function they are named after.

Looked at and left out:

- **`finishPing`'s loop** over every packet sent, under the lock: it looks
  wasteful, but costs 0.14 % of the CPU.
- **`replyMatches` outside the lock:** a reply that does not match must leave
  the entry in place, so the check and the removal have to be one step.

**Why (d) stayed although a benchmark got worse.** This bends the rule above, so
here is the reason. EngineFleet with 100 targets mostly waits for timers of 50
to 720 µs, with the CPU idle. The test, fixed before looking, was its CPU time
for a fixed number of rounds: it fell by 10 % (6.15 s to 5.56 s; 10 runs each),
and by 15 % with 1,000 targets. So the Pings do less work and the timers fire
later. The rows for A1-1 and A1-100 in step 4 will show whether real Pings
notice. A first version, with a pointer to the ICMP error in the channel, cost
6 to 8 % more in TrackerContention; the error now stays in the request's entry.

**Why (b) and (c) failed.** Both move work out of the lock, and both made it
slower when several threads want it, which is the case they were for. The
benchmark is steady enough to say so: the same build against itself differs by
less than 1 %. The likely reason, not proven, is that a thread that is back
sooner finds the lock taken more often. So less work under the lock is not a
gain in itself; (a) helped because it removed work altogether. With (b) gone,
write delays and timeouts still count from just after the wait for the lock, and
stay comparable with earlier results.

Each comparison's `benchstat.txt` is in `bench/load/results/microbench/`,
`2026-12-24-OLD-NEW` with `-contention` and `-fleet` for those benchmarks. The
commits in most of the names were rebuilt later and are gone; what they were:

| folder | compares |
|---|---|
| `cf8abdd-cf8abdd` | a build with itself: the noise |
| `cf8abdd-5c71ff7` | (a) with (b) |
| `cf8abdd-0bb42f6` | (a) with (c) |
| `0bb42f6-ca6a0a0` | (c) with (d), the first version |
| `cf8abdd-e55a585` | (a) with (d), as kept |
| `e55a585-0ce7a9c` | (d) with (e) |
| `0ce7a9c-b6bf6e9` | (e) with the shards, with the old address hash |
| `f8f67d8-a8dc8f9` | step 2 as kept with the shards as kept |

## Step 3: shards

**What they cost and gain in the benchmarks** (`f8f67d8` to `a8dc8f9`, on hp1).
TrackerContention, time per operation:

| sockets | 1 thread | 4 threads | 8 threads |
|---|---|---|---|
| 1 | +2.4 % | +11.8 % | +14.5 % |
| 4 | +1.5 % | -75.9 % | -67.8 % |
| 8 | +1.0 % | -77.4 % | -85.4 % |

HandleBatch with one socket is 4 to 5 % slower and HandleReply 2 to 3 %. One
socket is the default, so the shards make the engine slower for a user who
changes nothing. They have to earn that in step 4, with real traffic, to stay.

```go
// trackerShard holds the outstanding requests of the targets that hash to it.
type trackerShard struct {
    mu          sync.Mutex
    queue       expiryTracker
    active      map[netip.Addr]int
    nonces      *mrand.ChaCha8
    expirerRun  bool
    sleepUntil  time.Time
    wake        chan struct{}
    expiryTimer sleepTimer // only the running expirer uses it
}
```

**One shard per socket index, and no new option.** `WithSockets(n)` gives n
shards, and `shardFor(addr)` is `e.shards[socketIndex(addr, n)]`. The kernel
delivers a reply to the socket that sent the request, so a receiver looks in the
shard of its own socket (`receiverShard`): one lock per batch, and receivers of
different sockets do not meet. With the default of one socket
there is one shard, and nothing changes. The IPv4 and IPv6 sockets with the same
index share a shard.

| concern | how it is handled |
|---|---|
| "The soonest expiry does not shard cleanly" (the comment in `engine.go`) | It does not have to. Each shard has its own expirer, which needs only its own soonest. They start when needed and stop when idle, as now: at most n goroutines |
| A reply whose source belongs to another shard (forged, or answered from another address) | It names no request in the shard of the socket it came to, and is ignored. (At first `handleBatch` found the shard of each reply's address and changed lock when it differed. Using the socket's shard takes 5 to 10 % off HandleBatch and 3 to 6 % off HandleReply, and lets an address move to another socket) |
| Deadlock | No code holds two shard locks, or a shard lock together with `e.mu` |
| Several Pings to one address | Same address, same shard: `(addr, seq)` stays unique, and `active` counts correctly |
| Sequence numbers | Still engine-wide (`seqNext` is already atomic), so a late reply still cannot match a later Ping |
| `Close` while a Ping registers | Today `pingersWG.Add` cannot race with `Wait`, because both sides take `e.mu`. After cancelling, `Close` will take and release every shard's lock before it waits. A Ping then either registered before that and is waited for, or sees the cancellation |
| `sockets` and `available` | Written in `Start` before `started` is set, and cleared in `Close` after the last Ping ends. Pings read them in between without a lock |
| Nonces | One ChaCha8 per shard, each seeded from `crypto/rand` |
| False sharing | Shards are allocated separately. Padding only if `TrackerContention` shows a difference |

`e.mu` stays for `Start`, `Close` and the sockets. No packet touches it.

A target still has one shard, so many Pings to one address gain nothing, as with
sockets.

## Unit tests

All table-driven, with `description` and `expected`. "All backends" means the
row runs for each of the six. Tests that need time use `testing/synctest`, so
the times are exact and nothing sleeps.

`TestExpirerWake` (step 0; again with 4 shards in step 3)

| kind | description | expected |
|---|---|---|
| positive | a 10 ms Ping starts behind a 10 s one | fails after 10 ms; the other after 10 s |
| positive | timeouts of 5 s, 1 s and 10 ms, started in that order | each fails at its own timeout |
| negative | a 10 s Ping starts behind a 10 ms one | no wake-up; each fails at its own timeout |
| negative | the soonest is answered while the expirer sleeps | no failure for it; the next still fails on time |
| boundary | the same expiry as the one slept for | no wake-up; both fail on time |
| boundary | 1 ns sooner than the one slept for | one wake-up; both fail on time |
| corner | 100 sooner Pings before the expirer runs again | no push blocks; all fail on time |
| corner | `Close` while it sleeps, with a wake-up pending | `Close` returns at once; no goroutine left |

`TestTrackerTryPush` (step 2a, all backends)

| kind | description | expected |
|---|---|---|
| positive | an empty tracker | true; `get` returns the entry |
| positive | same address, another sequence | true; 2 entries |
| negative | the same (address, sequence) is outstanding | false; the first entry stays, 1 entry |
| boundary | sequences 0 and 65535 | true for both |
| corner | the same key after its removal | true |
| corner | same sequence, another address | true; 2 entries |

`TestTrackerRemoveEntry` (step 2a, all backends)

| kind | description | expected |
|---|---|---|
| positive | the soonest of 3 | true; `peek` returns the second |
| positive | the middle one of 3 | true; the other two leave in order |
| negative | an entry that was never pushed | false; the tracker is unchanged |
| negative | the same entry twice | true, then false |
| boundary | the only entry | true; empty, and `peek` reports none |
| corner | the key now belongs to another Ping's entry | false; that entry stays |
| corner | after `deleteAddr` for its address | false |

`TestPingResultChannel` (step 2d)

| kind | description | expected |
|---|---|---|
| positive | 3 packets, all answered | 3 successes, nil error |
| positive | success, timeout, success | 2 successes and 1 failure, for the right packets |
| negative | the caller cancels while waiting for packet 2 of 3 | 1 success; the caller's error |
| negative | the engine closes while waiting | the partial result; the "engine closed" error |
| boundary | count 0 | an empty result, nil error |
| boundary | count 1, cancelled before the call | 0 successes; the caller's error |
| corner | a result and then the cancellation are both queued | the result is counted, then the error returned |
| corner | cancelled when every packet has already resolved | the full result; no goroutine left |

`TestShardFor` (step 3)

| kind | description | expected |
|---|---|---|
| positive | 1,000 addresses, 4 shards, both families | the same index as the address's socket, always |
| boundary | 1 shard | always shard 0 |
| boundary | 64 shards | always 0–63 |
| corner | the same address 1,000 times | one shard |
| corner | a link-local IPv6 address with and without a zone | the same shard |

`TestReplyShard` (4 sockets with 3 receivers each; every row runs with a receiver
that reads single datagrams and with one that reads batches). It replaces
`TestHandleBatchShards`, which had batches with replies for several shards.

| kind | description | expected |
|---|---|---|
| positive | a reply read by the request's socket | 1 success; 1 lock taken |
| positive | 32 replies in one batch | 32 successes; 1 lock taken |
| negative | a reply read by another socket | ignored; the request stays outstanding |
| negative | a reply read by the socket the address hashes to, not the request's | ignored; the request stays outstanding |
| negative | a reply with the wrong nonce between good ones | rejected and counted; its request stays outstanding |
| negative | an ICMP error in another socket's queue | ignored |
| boundary | an empty batch | nothing happens; no lock taken |
| boundary | the first and the last receiver of a socket | the shard of their own socket |
| corner | the address hashes to another shard, as after a change of the number of sockets | found in the socket's shard |
| corner | only datagrams that cannot be parsed | no lock taken |
| corner | datagrams that cannot be parsed between good ones | the good ones succeed |
| corner | the same reply twice | 1 success; the second is unknown |
| corner | a late reply between good ones | counted as late; the good ones succeed |
| corner | an ICMP error in the socket's queue | resolves the request in the socket's shard |
| corner | a failed send finds another request's ICMP error | resolves that request, same shard |

The locks are counted through a hook that only tests set.

`TestShardedPings` (step 3, fake responder, 1 and 4 shards; both must give the
same results)

| kind | description | expected |
|---|---|---|
| positive | 200 targets × 5 packets, all answered | 1,000 successes |
| positive | the same with 1 in 5 dropped | exactly those packets fail, each at its own timeout |
| negative | nothing answers | 1,000 failures, none early |
| boundary | every target in one shard | the same results; only that shard's expirer ever ran |
| boundary | 64 shards and 1 target | the same results |
| corner | 50 Pings at once to one address | each gets its own replies |
| corner | sequence numbers wrap during the test | no reply reaches the wrong Ping |
| corner | afterwards | every shard is empty: no entry, no address, no expirer |

**Existing tests.** Those that use `e.queue`, `e.active` or `e.mu` move to
`e.shardFor(addr)`. `TestHotPathAllocs` gains a 4-shard row and still expects 0
allocations per packet.

## Race tests

They run under `go test -race`, as CI does, and once with `-count=20` before the
experiment. The outcome in every row also includes no race report, no deadlock
within 10 s and no goroutine left.

`TestShardRaces` (4 shards)

| kind | description | expected |
|---|---|---|
| positive | 64 goroutines ping 64 targets while replies arrive | every packet resolves exactly once |
| positive | short and long timeouts mixed, pushed from 32 goroutines | every timeout is reported once, never early |
| negative | half of the callers cancel at random moments | cancelled Pings return their error; the rest are complete |
| negative | ICMP errors, replies and timeouts race for the same requests | exactly one result per packet |
| boundary | the reply arrives at the moment of the timeout | exactly one result, whichever wins |
| boundary | the expirer stops as idle just as a request is pushed | the request still times out: no lost start |
| corner | `Close` while 64 goroutines call `Ping` | each returns a result or an error; `Close` returns |
| corner | the parent context is cancelled during that, then `Close` | the same |
| corner | `Close` called twice at once | both return the same error |
| corner | `ReadDelays`, `WriteDelays`, `LateReplies` and `Err` read during load | counts never go down |

**Mutation checks.** Each must make a test fail:

- A push that never signals `wake`.
- `sleepUntil` set after the unlock.
- `handleBatch`, `handleReplyMsg` or `handleICMPError` that uses the address's
  shard instead of the socket's.
- `Close` that skips the pass over the shard locks. The race rows do not catch
  this one, so `TestCloseWaitsForRegisteringPing` holds a Ping between its check
  and its registration. It runs in real time: under `synctest` time stands still
  while a goroutine waits for a mutex.
- An expirer that clears `expirerRun` after the unlock.
- `removeEntry` that does not check whose entry it is.

## Step 4: measure on hp1

A new experiment, `tracker-shards`, with a conf and a document like the others,
written up to "Expect" before it runs. Three engines, each from a clean commit
and built with `ENGINE_REF`, so that the cheap fixes and the shards are not
credited with each other's gains:

| engine | variants | rows | runs |
|---|---|---|---|
| before (after step 0) | 1 and 4 sockets | A1-1, A1-100, A1-1k, A1-10k, A5-c1, F1 | 3 |
| after step 2 | 1 and 4 sockets | the same | 3 |
| after step 3 | 1, 2, 4 and 8 sockets | the same | 3 |
| after step 3 | 1, 2, 4 and 8 sockets, profiled | A1-1k | 1 |

One profiled run of step 2 with 4 sockets gives the wait for the lock to compare
with. That is 149 runs of about 78 s: a little over 3 hours on the hosts. A1-1 is
there to show what an idle engine pays, which the sockets experiment did not
measure, and A5-c1 for the cost of short Pings.

Expected:

- **Shards work** if with 4 sockets A1-1k sends at least 10 % more than after
  step 2, the wait for the lock falls by more than half in the block profile,
  and A1-10k's read delay p50 falls below 65 ms.
- **They do not** if the wait only moves elsewhere (the scheduler, the kernel's
  send path) and the rate stays put. Then step 3 is not merged, and step 2
  stands on its own.
- With 1 socket, step 3 changes nothing beyond 2 %.
- No row gets worse by more than 2 %.

What it decides: whether to keep the shards, and the default for `WithSockets`.

## Order of work

| commit | contents |
|---|---|
| 1 | step 0: the expirer fix, with `TestExpirerWake` |
| 2 | step 1: benchmarks, and their baseline |
| 3–7 | step 2: a to e, one commit each, with its tests and `benchstat` result |
| 8 | step 3: shards, with their unit and race tests |
| 9 | step 4: the experiment's conf and document, up to "Expect" |
| 10 | results and conclusion |

Before each commit: `go vet`, `gofmt -l` and `go test -race -count=1` in the
root, `bench/load` and `bench/blackbox`; also the darwin build and the windows
vet.

## Risks

- **The gain may be small.** hp1 has 4 cores with 2 threads each, and with 4
  sockets it is already about 70 % busy. Even with no lock at all, using the
  rest gives at most about 40 % more.
- **More to get wrong when closing.** That is why the race tests have rows for
  it, and why shards come after the cheap fixes and not before.
- **The step 2 changes touch all six backends.** The tracker tests run on every
  one of them.

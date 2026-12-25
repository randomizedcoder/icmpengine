package icmpengine

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// inShard returns n addresses whose requests shard (of shards) holds.
func inShard(shard, shards, n int) []netip.Addr {
	addrs := make([]netip.Addr, 0, n)
	for i := 0; len(addrs) < n; i++ {
		if a := benchAddr(i); socketIndex(a, shards) == shard {
			addrs = append(addrs, a)
		}
	}
	return addrs
}

// checkShardsEmpty checks that no shard has an entry, an address or an expirer.
func checkShardsEmpty(t *testing.T, e *Engine) {
	t.Helper()
	for i, s := range e.shards {
		s.mu.Lock()
		if n, idx, active := s.queue.len(), trackerIndexLen(t, s.queue), len(s.active); n != 0 || idx != 0 || active != 0 || s.expirerRun {
			t.Errorf("shard %d: %d entries, %d addresses, %d active, expirer running: %t; want none", i, n, idx, active, s.expirerRun)
		}
		s.mu.Unlock()
	}
}

// TestShardFor checks that a target's shard is the one of its socket.
func TestShardFor(t *testing.T) {
	many := func(v6 bool) []netip.Addr {
		addrs := make([]netip.Addr, 1000)
		for i := range addrs {
			addrs[i] = benchAddr(i)
			if v6 {
				addrs[i] = netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 14: byte(i >> 8), 15: byte(i)}) //nolint:gosec // wrap is intended
			}
		}
		return addrs
	}
	same := make([]netip.Addr, 1000)
	for i := range same {
		same[i] = netip.MustParseAddr("192.0.2.1")
	}
	tests := []struct {
		description string
		shards      int
		addrs       []netip.Addr
		expected    int // different shards used
	}{
		{"positive: 1,000 IPv4 addresses, 4 shards", 4, many(false), 4},
		{"positive: 1,000 IPv6 addresses, 4 shards", 4, many(true), 4},
		{"boundary: 1 shard", 1, many(false), 1},
		{"boundary: 64 shards", 64, many(false), 64},
		{"corner: the same address 1,000 times", 4, same, 1},
		{
			"corner: a link-local IPv6 address with and without a zone", 64,
			[]netip.Addr{netip.MustParseAddr("fe80::1"), netip.MustParseAddr("fe80::1%eth0"), netip.MustParseAddr("fe80::1%eth1")},
			1,
		},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			e, err := New(WithSockets(tc.shards))
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			if len(e.shards) != tc.shards {
				t.Fatalf("%d shards, want %d", len(e.shards), tc.shards)
			}
			used := map[*trackerShard]bool{}
			for _, a := range tc.addrs {
				s := e.shardFor(a)
				used[s] = true
				if s != e.shards[socketIndex(a, tc.shards)] {
					t.Errorf("%s: not the shard of its socket", a)
				}
			}
			if len(used) != tc.expected {
				t.Errorf("%d shards used, want %d", len(used), tc.expected)
			}
		})
	}
}

// TestHandleBatchShards checks handleBatch when the replies of a batch belong
// to several of 4 shards: which requests they answer, and how often it takes a
// lock.
func TestHandleBatchShards(t *testing.T) {
	const shards, perShard, payload = 4, 32, 8
	targets := make([]netip.Addr, 0, shards*perShard) // targets[s*perShard+i] is target i of shard s
	for s := range shards {
		targets = append(targets, inShard(s, shards, perShard)...)
	}
	at := func(shard, i int) int { return shard*perShard + i }
	unasked := inShard(2, shards, perShard+1)[perShard] // no request to it

	type kind uint8
	const (
		good kind = iota
		badNonce
		unknown // from an address with nothing outstanding, in shard 2
		short
		late
	)
	type msg struct {
		target int
		kind   kind
	}
	run := func(n int, target func(i int) int) []msg {
		ms := make([]msg, n)
		for i := range ms {
			ms[i].target = target(i)
		}
		return ms
	}
	type result struct {
		successes, locks int
		rejected, late   uint64
	}
	tests := []struct {
		description string
		msgs        []msg
		expected    result
	}{
		{
			"positive: 32 replies, all from one shard",
			run(32, func(i int) int { return at(1, i) }), result{successes: 32, locks: 1},
		},
		{
			"positive: 32 replies alternating between 2 shards",
			run(32, func(i int) int { return at(i%2, i/2) }), result{successes: 32, locks: 32},
		},
		{
			"positive: a run from each of the 4 shards",
			run(32, func(i int) int { return at(i/8, i%8) }), result{successes: 32, locks: 4},
		},
		{
			"negative: a reply with the wrong nonce",
			[]msg{{at(0, 0), good}, {at(0, 1), badNonce}, {at(1, 0), badNonce}, {at(1, 1), good}},
			result{successes: 2, locks: 2, rejected: 2},
		},
		{
			"negative: from an address with nothing outstanding, in another shard",
			[]msg{{at(0, 0), good}, {0, unknown}, {at(0, 1), good}},
			result{successes: 2, locks: 3},
		},
		{"boundary: an empty batch", nil, result{}},
		{"boundary: a batch of 1", []msg{{at(3, 0), good}}, result{successes: 1, locks: 1}},
		{"boundary: only a datagram that cannot be parsed", []msg{{0, short}}, result{}},
		{
			"corner: the same reply twice in one batch",
			[]msg{{at(0, 0), good}, {at(0, 0), good}}, result{successes: 1, locks: 1},
		},
		{
			"corner: datagrams that cannot be parsed between good ones",
			[]msg{{0, short}, {at(0, 0), good}, {0, short}, {at(0, 1), good}, {0, short}},
			result{successes: 2, locks: 1},
		},
		{
			"corner: a late reply between good ones from another shard",
			[]msg{{at(0, 0), good}, {at(1, 0), late}, {at(0, 1), good}},
			result{successes: 2, locks: 3, late: 1},
		},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			e := sendEngine(t, WithSockets(shards), WithFakeSuccess(true))
			for _, s := range e.shards {
				s.expirerRun = true // it is not: nothing may time out here
			}
			var got result
			e.onBatchLock = func() { got.locks++ }

			sends := make([]*benchPing, len(targets))
			for i, a := range targets {
				p := newBenchPing(a)
				p.ps.shard = e.shardFor(a)
				p.ps.wire = echoHeaderLen + payload
				p.ps.base = sequence(i) //nolint:gosec // small
				if st, _, err := e.sendPacket(&p.ps, 0, true); st != sendOK || err != nil {
					t.Fatalf("sendPacket = %v, %v", st, err)
				}
				p.ps.pending.nonce = replyNonce
				sends[i] = p
			}
			now := time.Now()
			msgs := make([]rxMsg, len(tc.msgs))
			answered := map[int]bool{}
			for i, m := range tc.msgs {
				b, from := matchingReply(proto4, sequence(m.target), payload), targets[m.target] //nolint:gosec // small
				switch m.kind {
				case good:
					answered[m.target] = true
				case badNonce:
					b[echoHeaderLen] ^= 1
				case unknown:
					from = unasked
				case short:
					b = b[:echoHeaderLen-1]
				case late:
					sends[m.target].ps.pending.expiry = now.Add(-time.Second)
				}
				msgs[i] = rxMsg{b: b, addr: from}
			}

			e.handleBatch(msgs, now, proto4, 0, newBatchScratch(max(len(msgs), 1)))

			for i, p := range sends {
				select {
				case r := <-p.ps.sink.results:
					got.successes++
					if r.outcome != resultSuccess || !answered[i] {
						t.Errorf("target %d got %+v, answered: %t", i, r, answered[i])
					}
				default:
				}
			}
			got.rejected, got.late = e.RejectedReplies(), e.LateReplies()
			if got != tc.expected {
				t.Errorf("%+v, want %+v", got, tc.expected)
			}
			left := 0
			for _, s := range e.shards {
				left += s.queue.len()
			}
			if want := len(targets) - tc.expected.successes; left != want {
				t.Errorf("%d requests outstanding, want %d", left, want)
			}
		})
	}
}

// TestShardedPings runs whole Pings against a fake responder. How many shards
// there are must not show in the results. The clock is synctest's.
func TestShardedPings(t *testing.T) {
	const timeout = 500 * time.Millisecond
	distinct := func(n int) []netip.Addr {
		addrs := make([]netip.Addr, n)
		for i := range addrs {
			addrs[i] = benchAddr(i)
		}
		return addrs
	}
	repeated := func(n int) []netip.Addr {
		addrs := make([]netip.Addr, n)
		for i := range addrs {
			addrs[i] = benchAddr(0)
		}
		return addrs
	}
	// rtt tells every target and packet apart.
	rtt := func(a netip.Addr, i int) time.Duration {
		b := a.As4()
		return time.Duration(int(b[2])<<8+int(b[3])+1)*time.Microsecond + time.Duration(i)*time.Millisecond
	}
	never := func(netip.Addr, int) bool { return false }
	oneIn5 := func(a netip.Addr, i int) bool { return (int(a.As4()[3])+i)%5 == 0 }
	always := func(netip.Addr, int) bool { return true }
	tests := []struct {
		description string
		shards      []int
		targets     []netip.Addr
		count       int
		lost        func(a netip.Addr, i int) bool
		seqNext     uint32
		only        bool // only shard 0 may have run an expirer
		expected    int  // successes in all; the other packets time out
	}{
		{"positive: 200 targets, 5 packets each, all answered", []int{1, 4}, distinct(200), 5, never, 0, false, 1000},
		{"positive: 1 in 5 packets lost", []int{1, 4}, distinct(200), 5, oneIn5, 0, false, 800},
		{"negative: nothing answers", []int{1, 4}, distinct(200), 5, always, 0, false, 0},
		{"boundary: every target in one of the shards", []int{4}, inShard(0, 4, 50), 5, oneIn5, 0, true, 200},
		{"boundary: 64 shards and 1 target", []int{1, 64}, distinct(1), 5, never, 0, false, 5},
		{"corner: 50 Pings at once to one address", []int{1, 4}, repeated(50), 5, oneIn5, 0, false, 200},
		{"corner: the sequence numbers wrap", []int{1, 4}, distinct(200), 5, oneIn5, 65535 - 100, false, 800},
	}
	for _, tc := range tests {
		for _, shards := range tc.shards {
			t.Run(fmt.Sprintf("%s, %d shards", tc.description, shards), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					e := quietEngine(t, func(a netip.Addr, i int) (time.Duration, bool) {
						return rtt(a, i), !tc.lost(a, i)
					}, WithSockets(shards), WithTimeout(timeout))
					defer func() { _ = e.Close() }()
					e.seqNext.Store(tc.seqNext)

					var wg sync.WaitGroup
					var successes atomic.Int64
					for _, a := range tc.targets {
						wg.Go(func() {
							r, err := e.Ping(context.Background(), a, tc.count, 0)
							if err != nil {
								t.Errorf("Ping: %v", err)
							}
							var rtts []time.Duration
							var took time.Duration // each loss at its own timeout
							for i := range tc.count {
								if tc.lost(a, i) {
									took += timeout
									continue
								}
								rtts = append(rtts, rtt(a, i))
								took += rtt(a, i)
							}
							if fmt.Sprint(r.RTTs) != fmt.Sprint(rtts) || r.Failures != tc.count-len(rtts) || r.Duration != took {
								t.Errorf("%s: RTTs %v, %d failures, took %v; want %v, %d, %v",
									a, r.RTTs, r.Failures, r.Duration, rtts, tc.count-len(rtts), took)
							}
							successes.Add(int64(r.Successes))
						})
					}
					wg.Wait()
					time.Sleep(2 * timeout) // let the expirers find nothing left
					synctest.Wait()

					if got := int(successes.Load()); got != tc.expected {
						t.Errorf("%d successes, want %d", got, tc.expected)
					}
					checkShardsEmpty(t, e)
					for i, s := range e.shards {
						if ran := !s.sleepUntil.IsZero(); tc.only && ran != (i == 0) {
							t.Errorf("shard %d: its expirer slept: %t", i, ran)
						}
					}
				})
			})
		}
	}
}

// TestShardRaces has many goroutines use an engine with 4 shards at once. It
// is meant for the race detector. The clock is synctest's, so that timeouts
// can be required to be exact, and synctest fails a row that leaves a
// goroutine behind or waits for ever.
func TestShardRaces(t *testing.T) {
	const (
		shards = 4
		ms     = time.Millisecond
	)
	bg := context.Background()
	answer := func(d time.Duration) func(netip.Addr, int) (time.Duration, bool) {
		return func(netip.Addr, int) (time.Duration, bool) { return d, true }
	}
	// each runs fn n times at once and waits.
	each := func(n int, fn func(i int)) {
		var wg sync.WaitGroup
		for i := range n {
			wg.Go(func() { fn(i) })
		}
		wg.Wait()
	}
	// storm resolves requests by every means in resolve at the moment of
	// their timeout: each packet must have exactly one result.
	storm := func(t *testing.T, e *Engine, resolve ...func(seq sequence, a netip.Addr)) {
		const targets, count, timeout = 64, 20, 10 * ms
		var wg sync.WaitGroup
		for i := range targets {
			wg.Go(func() {
				r, err := e.Ping(bg, benchAddr(i), count, 0, PingTimeout(timeout), PayloadSize(0))
				if err != nil || r.Successes+r.Failures != count || r.Duration != count*timeout {
					t.Errorf("target %d: %d successes, %d failures in %v, %v; want %d in %v",
						i, r.Successes, r.Failures, r.Duration, err, count, count*timeout)
				}
			})
		}
		// Halfway through each timeout, aim for the moment it ends.
		time.Sleep(timeout / 2)
		for range count {
			for i := range targets {
				a := benchAddr(i)
				s := e.shardFor(a)
				s.mu.Lock()
				var p *pending
				for _, q := range s.queue.(*daryExpiry).h {
					if q.addr == a {
						p = q
					}
				}
				if p == nil {
					s.mu.Unlock()
					t.Errorf("target %d has no request outstanding", i)
					continue
				}
				seq := p.seq // not p: the next packet reuses the entry
				s.mu.Unlock()
				for _, fn := range resolve {
					wg.Go(func() { time.Sleep(timeout / 2); fn(seq, a) })
				}
			}
			time.Sleep(timeout)
		}
		wg.Wait()
	}
	reply := func(e *Engine) func(sequence, netip.Addr) {
		return func(seq sequence, a netip.Addr) {
			e.handleBatch([]rxMsg{{b: echoReply(seq, echoHeaderLen), addr: a}}, time.Now(), proto4, 0, newBatchScratch(1))
		}
	}
	icmpError := func(e *Engine) func(sequence, netip.Addr) {
		return func(seq sequence, a netip.Addr) {
			e.handleICMPError(icmpErrorEvent{dst: a, seq: seq, hasSeq: true, err: ICMPError{Kind: Unreachable}})
		}
	}
	// pingUntilClosed pings from 64 goroutines until the engine refuses.
	pingUntilClosed := func(t *testing.T, e *Engine) *sync.WaitGroup {
		var wg sync.WaitGroup
		for i := range 64 {
			wg.Go(func() {
				for {
					r, err := e.Ping(bg, benchAddr(i), 1, 0)
					if err != nil {
						return
					}
					if r.Successes != 1 {
						t.Errorf("target %d: %+v without an error", i, r)
					}
				}
			})
		}
		return &wg
	}

	tests := []struct {
		description string
		reply       func(netip.Addr, int) (time.Duration, bool) // nil: nothing answers
		run         func(t *testing.T, e *Engine, cancel context.CancelFunc)
		closed      bool // run closes the engine
	}{
		{
			description: "positive: 64 goroutines ping 64 targets while replies arrive",
			reply:       answer(ms),
			run: func(t *testing.T, e *Engine, _ context.CancelFunc) {
				each(64, func(i int) {
					if r, err := e.Ping(bg, benchAddr(i), 50, 0); err != nil || r.Successes != 50 || r.Failures != 0 {
						t.Errorf("target %d: %d successes, %d failures, %v; want 50, 0", i, r.Successes, r.Failures, err)
					}
				})
			},
		},
		{
			description: "positive: short and long timeouts mixed, from 32 goroutines",
			run: func(t *testing.T, e *Engine, _ context.CancelFunc) {
				each(32, func(g int) {
					rng := rand.New(rand.NewPCG(1, uint64(g))) //nolint:gosec // g >= 0
					for i := range 50 {
						d := time.Duration(1 + rng.IntN(1000)*rng.IntN(1000)) // 1 ns to 1 ms
						r, err := e.Ping(bg, benchAddr(g*50+i), 1, 0, PingTimeout(d))
						if err != nil || r.Failures != 1 || r.Successes != 0 || r.Duration != d {
							t.Errorf("%d failures after %v, %v; want 1 after %v", r.Failures, r.Duration, err, d)
						}
					}
				})
			},
		},
		{
			description: "negative: half of the callers cancel at random moments",
			reply:       answer(ms),
			run: func(t *testing.T, e *Engine, _ context.CancelFunc) {
				each(64, func(i int) {
					ctx, cancel := context.WithCancel(bg)
					defer cancel()
					if i%2 == 0 {
						time.AfterFunc(time.Duration(rand.IntN(int(10*ms))), cancel)
					}
					r, err := e.Ping(ctx, benchAddr(i), 20, 0)
					if i%2 == 0 {
						if !errors.Is(err, context.Canceled) || r.Failures != 0 || r.Successes > 10 {
							t.Errorf("canceled: %d successes, %d failures, %v", r.Successes, r.Failures, err)
						}
					} else if err != nil || r.Successes != 20 {
						t.Errorf("not canceled: %d successes, %v; want 20", r.Successes, err)
					}
				})
			},
		},
		{
			description: "negative: ICMP errors, replies and timeouts race for the same requests",
			run: func(t *testing.T, e *Engine, _ context.CancelFunc) {
				storm(t, e, reply(e), icmpError(e), reply(e))
			},
		},
		{
			description: "boundary: the reply arrives at the moment of the timeout",
			run: func(t *testing.T, e *Engine, _ context.CancelFunc) {
				storm(t, e, reply(e))
			},
		},
		{
			description: "boundary: the expirer stops as idle just as a request is pushed",
			run: func(t *testing.T, e *Engine, _ context.CancelFunc) {
				// One request at a time for each target, all in one shard: it
				// runs empty at every timeout, as the next ones are pushed.
				addrs := inShard(1, shards, 3)
				each(len(addrs), func(i int) {
					r, err := e.Ping(bg, addrs[i], 300, 0, PingTimeout(ms))
					if err != nil || r.Failures != 300 || r.Duration != 300*ms {
						t.Errorf("%d failures in %v, %v; want 300 in 300ms", r.Failures, r.Duration, err)
					}
				})
			},
		},
		{
			description: "corner: Close while 64 goroutines call Ping",
			reply:       answer(time.Microsecond),
			run: func(t *testing.T, e *Engine, _ context.CancelFunc) {
				wg := pingUntilClosed(t, e)
				time.Sleep(50 * time.Microsecond)
				if err := e.Close(); err != nil {
					t.Errorf("Close: %v", err)
				}
				wg.Wait()
			},
			closed: true,
		},
		{
			description: "corner: the parent context is canceled during that, then Close",
			reply:       answer(time.Microsecond),
			run: func(t *testing.T, e *Engine, cancel context.CancelFunc) {
				wg := pingUntilClosed(t, e)
				time.Sleep(50 * time.Microsecond)
				cancel()
				if err := e.Close(); err != nil {
					t.Errorf("Close: %v", err)
				}
				wg.Wait()
			},
			closed: true,
		},
		{
			description: "corner: Close called twice at once",
			reply:       answer(time.Microsecond),
			run: func(t *testing.T, e *Engine, _ context.CancelFunc) {
				wg := pingUntilClosed(t, e)
				fatal := errors.New("a receiver failed")
				e.setErr(fatal)
				each(2, func(int) {
					if err := e.Close(); !errors.Is(err, fatal) {
						t.Errorf("Close = %v, want %v", err, fatal)
					}
				})
				wg.Wait()
			},
			closed: true,
		},
		{
			description: "corner: ReadDelays, WriteDelays, LateReplies and Err read during load",
			run: func(t *testing.T, e *Engine, _ context.CancelFunc) {
				const loaders, rounds = 8, 500
				var loading sync.WaitGroup
				for g := range loaders {
					loading.Go(func() {
						p := newBenchPing(benchAddr(g))
						for range rounds {
							m := p.register(t, e)
							p.ps.pending.wrote.Store(time.Now().UnixNano())
							m.meta.kernel = time.Now().Round(0)
							e.handleBatch([]rxMsg{m}, time.Now(), proto4, g%2, p.sc)
							p.taken(t)
						}
						p.ps.shard.mu.Lock() // no registerPing, so no finishPing
						p.ps.shard.queue.deleteAddr(p.ps.addr)
						p.ps.shard.mu.Unlock()
					})
				}
				var stop atomic.Bool
				var reading sync.WaitGroup
				for range 2 {
					reading.Go(func() {
						var read, write, late uint64
						for !stop.Load() {
							r, w, l := e.ReadDelays().Total(), e.WriteDelays().Total(), e.LateReplies()
							if r < read || w < write || l < late {
								t.Errorf("counts went down: %d, %d, %d after %d, %d, %d", r, w, l, read, write, late)
							}
							if err := e.Err(); err != nil {
								t.Errorf("Err: %v", err)
							}
							read, write, late = r, w, l
						}
					})
				}
				loading.Wait()
				stop.Store(true)
				reading.Wait()
				if r, w := e.ReadDelays().Total(), e.WriteDelays().Total(); r != loaders*rounds || w != loaders*rounds {
					t.Errorf("%d read delays and %d write delays, want %d of each", r, w, loaders*rounds)
				}
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				e, err := New(WithFakeSuccess(true), WithSockets(shards))
				if err != nil {
					t.Fatalf("New: %v", err)
				}
				e.responder = tc.reply
				if e.responder == nil {
					e.responder = func(netip.Addr, int) (time.Duration, bool) { return 0, false }
				}
				ctx, cancel := context.WithCancel(bg)
				defer cancel()
				if err := e.Start(ctx); err != nil {
					t.Fatalf("Start: %v", err)
				}
				defer func() { _ = e.Close() }()
				tc.run(t, e, cancel)
				if !tc.closed {
					time.Sleep(time.Hour) // let the expirers find nothing left
					synctest.Wait()
					checkShardsEmpty(t, e)
				}
			})
		})
	}
}

// heldContext holds the first call of Err between reading the error and
// returning it, until release is closed.
type heldContext struct {
	context.Context
	once    sync.Once
	reached chan struct{}
	release chan struct{}
}

func (c *heldContext) Err() error {
	err := c.Context.Err()
	c.once.Do(func() {
		close(c.reached)
		<-c.release
	})
	return err
}

// TestCloseWaitsForRegisteringPing holds a Ping between its check that the
// engine is open and being counted, and calls Close: Close must wait for it.
// It runs in real time, since synctest's clock stands still while a goroutine
// waits for a mutex. A slow machine can hide a failure, but not cause one.
func TestCloseWaitsForRegisteringPing(t *testing.T) {
	tests := []struct {
		description string
		shards      int
		expected    bool // Close is still waiting while the Ping is held
	}{
		{"boundary: 1 shard", 1, true},
		{"positive: 4 shards", 4, true},
		{"boundary: 64 shards", 64, true},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			e := quietEngine(t, nil, WithSockets(tc.shards))
			held := &heldContext{Context: e.ctx, reached: make(chan struct{}), release: make(chan struct{})}
			e.ctx = held

			pinged, closed := make(chan error, 1), make(chan error, 1)
			go func() {
				_, err := e.Ping(context.Background(), benchAddr(1), 1, 0)
				pinged <- err
			}()
			<-held.reached
			go func() { closed <- e.Close() }()

			waiting := true
			select {
			case <-closed:
				waiting = false
			case <-time.After(50 * time.Millisecond):
			}
			if waiting != tc.expected {
				t.Errorf("Close waiting for the Ping: %t, want %t", waiting, tc.expected)
			}
			close(held.release)
			if err := <-pinged; !errors.Is(err, context.Canceled) {
				t.Errorf("Ping = %v, want %v", err, context.Canceled)
			}
			if waiting {
				if err := <-closed; err != nil {
					t.Errorf("Close = %v", err)
				}
			}
			checkShardsEmpty(t, e)
		})
	}
}

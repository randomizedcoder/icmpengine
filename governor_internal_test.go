package icmpengine

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/net/icmp"
)

// TestDecide checks when the number of sockets grows and shrinks. The queues
// are per socket, for as many sockets as there are at each sample.
func TestDecide(t *testing.T) {
	const (
		tick = governorTick
		busy = 100_000 // packets per second
	)
	// steps are samples that are alike.
	type steps struct {
		n           int
		interval    time.Duration
		send, reply float64       // queues
		more        time.Duration // on top of both waits, if there are any
		rate        float64
		active      int
	}
	pressed := func(n int) steps {
		return steps{n: n, interval: tick, send: 1087, reply: 4, rate: busy, active: 1000}
	}
	at := func(n int, interval time.Duration, rate float64) steps {
		return steps{n: n, interval: interval, send: 1, reply: 1, rate: rate, active: 1000}
	}
	start := func(limit int, grownFrom ...int) governorState { // the last is the present number
		st := governorState{limit: limit, sockets: grownFrom[len(grownFrom)-1]}
		for _, n := range grownFrom[:len(grownFrom)-1] {
			st.grown[st.depth] = growth{from: n, rate: busy}
			st.depth++
		}
		return st
	}
	// quiet has these queues per socket, at the rate of the growth.
	quiet := func(d time.Duration, send, reply float64) steps {
		return steps{n: int(d / tick), interval: tick, send: send, reply: reply, rate: busy, active: 1000}
	}
	// wrong is n tries with fewer sockets in a row that were wrong, and then the
	// samples after them.
	wrong := func(n int, after ...steps) []steps {
		var all []steps
		for i := range n {
			all = append(all, quiet(min(probeFirst<<i, probeMost), 5, 5), pressed(2))
		}
		return append(all, after...)
	}
	const sec = time.Second
	failed := func(st governorState) governorState { st.backoff = growBackoff; return st }
	type result struct{ sockets, changes int }
	one, two, four := start(4, 1), start(4, 1, 2), start(4, 1, 2, 4)
	tests := []struct {
		description string
		state       governorState
		samples     []steps
		expected    result
	}{
		{"positive: 1,087 waiting to be sent, for 2 samples", one, []steps{pressed(2)}, result{2, 1}},
		{"positive: 10,000 replies waiting and 5 to be sent, for 2 samples", one, []steps{{2, tick, 5, 10_000, 0, busy, 1000}}, result{2, 1}},
		{"positive: the pressure lasts 4 samples", one, []steps{pressed(4)}, result{4, 2}},
		{"positive: 4 sockets, below half of the rate for 10 s", four, []steps{at(40, tick, busy/2-1000)}, result{2, 1}},
		{"negative: F1 as recorded, 16 to be sent and 24 replies", one, []steps{{100, tick, 16, 24, 0, busy, 1000}}, result{1, 0}},
		{"negative: one sample of pressure, then none", one, []steps{pressed(1), at(1, tick, busy), pressed(1), at(1, tick, busy)}, result{1, 0}},
		{"negative: pressure from a single address", one, []steps{{100, tick, 1087, 10_000, 0, busy, 1}}, result{1, 0}},
		{"boundary: exactly 32 to be sent", one, []steps{{10, tick, growSendQueue, 0, 0, busy, 1000}}, result{1, 0}},
		{"boundary: just above 32 to be sent", one, []steps{{2, tick, growSendQueue, 0, 1, busy, 1000}}, result{2, 1}},
		{"boundary: exactly 256 replies", one, []steps{{10, tick, 0, growReplyQueue, 0, busy, 1000}}, result{1, 0}},
		{"boundary: just above 256 replies", one, []steps{{2, tick, 0, growReplyQueue, 1, busy, 1000}}, result{2, 1}},
		{"boundary: 3 addresses are too few for 2 sockets", one, []steps{{10, tick, 1087, 0, 0, busy, 3}}, result{1, 0}},
		{"boundary: 4 addresses are enough for 2 sockets", one, []steps{{10, tick, 1087, 0, 0, busy, 4}}, result{2, 1}},
		{"boundary: already at the maximum", four, []steps{pressed(100)}, result{4, 0}},
		{"boundary: the maximum is 1", start(1, 1), []steps{pressed(100)}, result{1, 0}},
		{"boundary: from 1 to 64, the most there can be", start(64, 1), []steps{pressed(100)}, result{64, 6}},
		{"boundary: exactly half of the rate for 10 s", four, []steps{at(40, tick, busy/2)}, result{4, 0}},
		{"boundary: a low rate for one sample less than 10 s", four, []steps{at(39, tick, 0)}, result{4, 0}},
		{"corner: the maximum is 3", start(3, 1), []steps{pressed(100)}, result{3, 2}},
		{"corner: the maximum is 3, and the load ends", start(3, 1, 2, 3), []steps{at(40, tick, 0)}, result{2, 1}},
		{"corner: a low rate for 9 s, a busy sample, and low again for 9 s", four, []steps{at(36, tick, 0), at(1, tick, busy), at(36, tick, 0)}, result{4, 0}},
		{"corner: the rate swings between 60 and 100 %", four, slices.Repeat([]steps{at(1, tick, 0.6*busy), at(1, tick, busy)}, 50), result{4, 0}},
		{"corner: pressure, 59 s after a failure to grow", failed(one), []steps{at(1, 58500*time.Millisecond, busy), pressed(2)}, result{1, 0}},
		{"corner: pressure, 60 s after a failure to grow", failed(one), []steps{at(1, 59500*time.Millisecond, busy), pressed(2)}, result{2, 1}},
		{"corner: a sample over no time", one, []steps{pressed(1), {1, 0, 0, 0, time.Second, 0, 1000}, {1, -tick, 0, 0, time.Second, 0, 1000}}, result{1, 0}},
		{"positive: grown by chance: short queues for 30 s, at the same rate", two, []steps{quiet(30*sec, 5, 5)}, result{1, 1}},
		{"positive: the same from 4 sockets, for a minute", four, []steps{quiet(60*sec, 2, 2)}, result{1, 2}},
		{"negative: the packets to be sent would be too many for 1 socket", two, []steps{quiet(120*sec, 9, 0)}, result{2, 0}},
		{"negative: the replies would be too many for 1 socket", two, []steps{quiet(120*sec, 0, 65)}, result{2, 0}},
		{"boundary: short queues for one sample less than 30 s", two, []steps{quiet(30*sec-tick, 5, 5)}, result{2, 0}},
		{"boundary: queues of exactly half the limits on 1 socket", two, []steps{quiet(30*sec, growSendQueue/4, growReplyQueue/4)}, result{1, 1}},
		{"corner: some long queues, but short on average", two, slices.Repeat([]steps{quiet(9*tick, 1, 1), quiet(tick, 40, 1)}, 12), result{1, 1}},
		{"corner: that was wrong: the next try is after 60 s, not sooner", two, []steps{quiet(30*sec, 5, 5), pressed(2), quiet(60*sec-tick, 5, 5)}, result{2, 2}},
		{"corner: and then it comes", two, []steps{quiet(30*sec, 5, 5), pressed(2), quiet(60*sec, 5, 5)}, result{1, 3}},
		{"corner: pressure long after a try does not make the next one later", two, []steps{quiet(30*sec, 5, 5), at(40, tick, busy), pressed(2), quiet(30*sec, 5, 5)}, result{1, 3}},
		{"boundary: after 6 wrong tries, the next is after 16 minutes", two, wrong(6, quiet(16*time.Minute-tick, 5, 5)), result{2, 12}},
		{"corner: it never waits longer than that", two, wrong(6, quiet(16*time.Minute, 5, 5)), result{1, 13}},
		{"corner: another load starts from 30 s again", two, []steps{quiet(30*sec, 5, 5), pressed(2), at(40, tick, 0), pressed(2), quiet(30*sec, 5, 5)}, result{1, 5}},
		{"corner: no Ping active for 20 s", four, []steps{{20, governorIdle, 0, 0, 0, 0, 0}}, result{1, 2}},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			st := tc.state
			changes := 0
			for _, step := range tc.samples {
				for range step.n {
					all := float64(step.interval) * float64(st.sockets)
					s := pressureSample{
						interval: step.interval, active: step.active,
						packets:  uint64(max(step.rate*step.interval.Seconds(), 0)),
						sendWait: time.Duration(step.send * all), replyWait: time.Duration(step.reply * all),
					}
					if step.send > 0 || step.interval <= 0 {
						s.sendWait += step.more
					}
					if step.reply > 0 {
						s.replyWait += step.more
					}
					next := decide(st, s)
					if next.sockets != st.sockets {
						changes++
					}
					st = next
				}
			}
			if got := (result{st.sockets, changes}); got != tc.expected {
				t.Errorf("%+v, want %+v", got, tc.expected)
			}
		})
	}
}

func BenchmarkDecide(b *testing.B) {
	st := governorState{limit: 4, sockets: 1}
	s := pressureSample{interval: governorTick, active: 1000, packets: 25_000, sendWait: time.Minute}
	b.ReportAllocs()
	for i := 0; b.Loop(); i++ {
		s.packets = uint64(i) % 50_000 //nolint:gosec // i >= 0
		st = decide(st, s)
	}
}

// unopenedEngine returns an engine whose Pings write through writePacket, with
// no sockets and no receivers.
func unopenedEngine(t *testing.T, opts ...Option) *Engine {
	t.Helper()
	e := sendEngine(t, opts...)
	e.started.Store(true)
	e.available[proto4] = true
	return e
}

// TestPressureSample checks what the shards count for the governor, as the
// queues that follow from it in an interval of 250 ms. The clock is synctest's.
func TestPressureSample(t *testing.T) {
	const ms = time.Millisecond
	// ping sends one packet to each of n targets at once. Nothing answers.
	ping := func(n int) func(*testing.T, *Engine) {
		return func(t *testing.T, e *Engine) {
			var wg sync.WaitGroup
			for i := range n {
				wg.Go(func() {
					if _, err := e.Ping(context.Background(), benchAddr(i), 1, 0); err != nil {
						t.Errorf("Ping: %v", err)
					}
				})
			}
			wg.Wait()
		}
	}
	// replies has n requests answered in one batch, or one by one, each reply
	// read late after it arrived. Unstamped ones have no kernel time, and those to
	// unknown requests come too late for them.
	replies := func(n int, late time.Duration, batch, stamped, unknown bool) func(*testing.T, *Engine) {
		return func(t *testing.T, e *Engine) {
			msgs := make([]rxMsg, n)
			for i := range msgs {
				p := newBenchPing(benchAddr(i))
				msgs[i] = p.register(t, e)
				if unknown {
					e.leaveShard(&p.ps)
				}
			}
			e.samplePressure(ms) // not the packets
			time.Sleep(time.Second)
			for i := range msgs {
				if stamped {
					msgs[i].meta.kernel = time.Now().Add(-late).Round(0)
				}
			}
			if batch {
				e.handleBatch(e.shards[0], msgs, time.Now(), proto4, 0, newBatchScratch(n))
				return
			}
			for _, m := range msgs {
				e.handleReplyMsg(e.shards[0], m.b, m.meta, &net.UDPAddr{IP: m.addr.AsSlice()}, time.Now(), proto4, 0)
			}
		}
	}
	type result struct {
		send, reply float64
		packets     uint64
	}
	tests := []struct {
		description string
		sockets     int
		write       time.Duration // how long a write takes
		writeErr    error
		run         func(t *testing.T, e *Engine)
		expected    result
	}{
		{"positive: 100 packets wait 10 ms each", 1, 10 * ms, nil, ping(100), result{4, 0, 100}},
		{"positive: the same over 2 sockets", 2, 10 * ms, nil, ping(100), result{2, 0, 100}},
		{"positive: a batch of 32 replies, each read 1 ms late", 1, 0, nil, replies(32, ms, true, true, false), result{0, 32.0 / 250, 0}},
		{"positive: 32 replies one by one, each read 1 ms late", 1, 0, nil, replies(32, ms, false, true, false), result{0, 32.0 / 250, 0}},
		{"negative: replies without a kernel timestamp", 1, 0, nil, replies(32, ms, true, false, false), result{}},
		{"negative: the same, to unknown requests", 1, 0, nil, replies(32, ms, true, false, true), result{}},
		{"boundary: no packets", 1, 0, nil, func(*testing.T, *Engine) {}, result{}},
		{"corner: replies read so late that their requests have timed out", 1, 0, nil, replies(32, 500*ms, true, true, true), result{0, 64, 0}},
		{"corner: the same one by one", 1, 0, nil, replies(32, 500*ms, false, true, true), result{0, 64, 0}},
		{"corner: sampled before", 1, 10 * ms, nil, func(t *testing.T, e *Engine) { ping(100)(t, e); e.samplePressure(ms) }, result{}},
		{"corner: a packet waits longer than the interval", 1, 1000 * ms, nil, func(t *testing.T, e *Engine) {
			var wg sync.WaitGroup
			wg.Go(func() { ping(1)(t, e) })
			time.Sleep(500 * ms)
			if s := e.samplePressure(governorTick); s.sendWait != 0 || s.packets != 1 {
				t.Errorf("while it waits: %+v, want 1 packet and no wait", s)
			}
			wg.Wait()
		}, result{4, 0, 0}},
		{"corner: the write fails, 3 times", 1, 10 * ms, syscall.EMSGSIZE, ping(1), result{30.0 / 250, 0, 1}},
	}
	orig := writePacket
	t.Cleanup(func() { writePacket = orig })
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				writePacket = func(*icmp.PacketConn, []byte, *net.UDPAddr) error { time.Sleep(tc.write); return tc.writeErr }
				e := unopenedEngine(t, WithSockets(tc.sockets), WithTimeout(2*time.Second))
				tc.run(t, e)
				s := e.samplePressure(governorTick)
				send, reply := s.queues(tc.sockets)
				if got := (result{send, reply, s.packets}); got != tc.expected || s.active != 0 {
					t.Errorf("%+v and %d active, want %+v and none", got, s.active, tc.expected)
				}
			})
		})
	}
}

// TestWithAutoSockets checks the range New accepts, and which option wins.
func TestWithAutoSockets(t *testing.T) {
	type result struct {
		err         bool
		first, most int
		auto        bool
	}
	tests := []struct {
		description string
		opts        []Option
		procs       int // GOMAXPROCS
		expected    result
	}{
		{"positive: maximum 4", []Option{WithAutoSockets(4)}, 64, result{first: 1, most: 4, auto: true}},
		{"boundary: maximum 1", []Option{WithAutoSockets(1)}, 64, result{first: 1, most: 1, auto: true}},
		{"boundary: maximum 64", []Option{WithAutoSockets(64)}, 64, result{first: 1, most: 64, auto: true}},
		{"boundary: maximum 65", []Option{WithAutoSockets(65)}, 64, result{err: true}},
		{"boundary: maximum 65 with GOMAXPROCS 2", []Option{WithAutoSockets(65)}, 2, result{err: true}},
		{"negative: maximum 0", []Option{WithAutoSockets(0)}, 64, result{err: true}},
		{"negative: maximum -1", []Option{WithAutoSockets(-1)}, 64, result{err: true}},
		{"corner: after WithSockets", []Option{WithSockets(2), WithAutoSockets(4)}, 64, result{first: 1, most: 4, auto: true}},
		{"corner: before WithSockets", []Option{WithAutoSockets(4), WithSockets(2)}, 64, result{first: 2, most: 2}},
		{"corner: maximum 64 with GOMAXPROCS 2", []Option{WithAutoSockets(64)}, 2, result{first: 1, most: 2, auto: true}},
		{"corner: WithSockets is not bound by GOMAXPROCS", []Option{WithSockets(4)}, 2, result{first: 4, most: 4}},
		{"corner: fake-success mode", []Option{WithAutoSockets(4), WithFakeSuccess(true)}, 64, result{first: 1, most: 4, auto: true}},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(tc.procs))
			e, err := New(tc.opts...)
			if err != nil || tc.expected.err {
				if (err != nil) != tc.expected.err {
					t.Errorf("New: %v, want an error: %t", err, tc.expected.err)
				}
				return
			}
			if got := (result{false, e.Sockets(), e.nSockets, e.autoSockets}); got != tc.expected {
				t.Errorf("%+v, want %+v", got, tc.expected)
			}
			if len(e.shards) != tc.expected.most || len(e.readDelays[0]) != defaultReceivers4*tc.expected.most {
				t.Errorf("%d shards and %d histograms, want room for %d sockets", len(e.shards), len(e.readDelays[0]), tc.expected.most)
			}
			if !e.fakeSuccess {
				return
			}
			if err := e.Start(context.Background()); err != nil {
				t.Fatalf("Start: %v", err)
			}
			if r, err := e.Ping(context.Background(), benchAddr(1), 3, 0); err != nil || r.Successes != 3 {
				t.Errorf("Ping: %d successes, %v; want 3", r.Successes, err)
			}
			e.governorWG.Wait() // hangs if there is a governor
			if err := e.Close(); err != nil {
				t.Errorf("Close: %v", err)
			}
		})
	}
}

// TestGovernor runs the governor over a made-up load, in synctest's time. Its
// sockets are not real, and nobody reads them.
func TestGovernor(t *testing.T) {
	const second = time.Second
	// phase is a load: packets per second, and how many wait to be sent.
	type phase struct {
		took    time.Duration
		rate    int
		waiting int
		active  int
		fail    bool // opening a socket fails
	}
	light := func(d time.Duration) phase { return phase{d, 10_000, 1, 1000, false} }
	heavy := func(d time.Duration) phase { return phase{d, 100_000, 1000, 1000, false} }
	broken := func(d time.Duration) phase { return phase{d, 100_000, 1000, 1000, true} }
	tests := []struct {
		description string
		phases      []phase
		expected    []int // sockets at the end of each phase
		warnings    int64
	}{
		{"positive: grows within 2 s, shrinks after the load", []phase{light(10 * second), heavy(2 * second), heavy(20 * second), light(9 * second), light(12 * second)}, []int{1, 4, 4, 4, 1}, 0},
		{"positive: grown by a burst of 1.5 s, back while the rate stays", []phase{light(second), {1500 * time.Millisecond, 10_000, 1000, 1000, false}, light(20 * second), light(45 * second)}, []int{1, 4, 4, 1}, 0},
		{"positive: grows within 2 s of being idle", []phase{{10 * second, 0, 0, 0, false}, heavy(2 * second)}, []int{1, 4}, 0},
		{"negative: a light load", []phase{light(60 * second)}, []int{1}, 0},
		{"boundary: a burst shorter than 2 samples", []phase{light(second), heavy(200 * time.Millisecond), light(5 * second)}, []int{1, 1, 1}, 0},
		{"corner: no socket can be opened: tried once a minute", []phase{broken(150 * second)}, []int{1}, 3},
		{"corner: opening works again a minute later", []phase{broken(10 * second), heavy(45 * second), heavy(10 * second)}, []int{1, 1, 4}, 1},
	}
	origListen, origConfigure := listenPacket, configure
	t.Cleanup(func() { listenPacket, configure = origListen, origConfigure })
	configure = func(*icmp.PacketConn, protocol, int, int, bool) error { return nil }
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(4))
			synctest.Test(t, func(t *testing.T) {
				var fail atomic.Bool
				listenPacket = func(string, string) (*icmp.PacketConn, error) {
					if fail.Load() {
						return nil, syscall.EMFILE
					}
					return new(icmp.PacketConn), nil
				}
				var warnings atomic.Int64
				e, err := New(WithAutoSockets(4), WithReceivers(0, 1), WithIPv6(false), WithKernelTimestamps(false),
					WithLogger(slog.New(countingHandler{msg: "opening more sockets", n: &warnings})))
				if err != nil {
					t.Fatalf("New: %v", err)
				}
				if err := e.Start(context.Background()); err != nil {
					t.Fatalf("Start: %v", err)
				}
				defer func() { _ = e.Close() }()
				var got []int
				s := e.shards[0]
				for _, p := range tc.phases {
					fail.Store(p.fail)
					s.mu.Lock()
					clear(s.active)
					for i := range p.active {
						s.active[benchAddr(i)] = 1
					}
					s.mu.Unlock()
					const step = 10 * time.Millisecond
					for range p.took / step {
						time.Sleep(step)
						s.mu.Lock()
						s.packets += uint64(p.rate) / 100             //nolint:gosec // positive
						s.sendWait += step * time.Duration(p.waiting) //nolint:durationcheck // a count
						s.mu.Unlock()
					}
					got = append(got, e.Sockets())
				}
				if !slices.Equal(got, tc.expected) {
					t.Errorf("sockets after each phase: %v, want %v", got, tc.expected)
				}
				if n := warnings.Load(); n != tc.warnings {
					t.Errorf("%d warnings, want %d", n, tc.warnings)
				}
			})
		})
	}
}

// openRecorder is a listenPacket that keeps what it opened. Before each open
// it calls before, if set, with the number of the call, and fails if that says
// so.
type openRecorder struct {
	mu     sync.Mutex
	calls  int
	before func(call int, network string) error
	opened []*icmp.PacketConn
}

func recordOpens(t *testing.T, before func(call int, network string) error) *openRecorder {
	t.Helper()
	rec := &openRecorder{before: before}
	orig := listenPacket
	t.Cleanup(func() { listenPacket = orig })
	listenPacket = func(network, address string) (*icmp.PacketConn, error) {
		rec.mu.Lock()
		defer rec.mu.Unlock()
		rec.calls++
		if rec.before != nil {
			if err := rec.before(rec.calls, network); err != nil {
				return nil, err
			}
		}
		c, err := orig(network, address)
		if err == nil {
			rec.opened = append(rec.opened, c)
		}
		return c, err
	}
	return rec
}

// open returns how many of the recorded sockets are open: a closed one refuses a
// deadline.
func (rec *openRecorder) open() int {
	rec.mu.Lock()
	defer rec.mu.Unlock()
	n := 0
	for _, c := range rec.opened {
		if c.SetWriteDeadline(time.Time{}) == nil {
			n++
		}
	}
	return n
}

// loopbackTargets returns n IPv4 loopback targets.
func loopbackTargets(n, count int, interval time.Duration) []Target {
	targets := make([]Target, n)
	for i := range targets {
		targets[i] = Target{Addr: netip.AddrFrom4([4]byte{127, 0, 4, byte(i + 1)}), Count: count, Interval: interval} //nolint:gosec // small
	}
	return targets
}

// runningReceivers returns how many receivers run. It looks at the stacks, as a
// difference of runtime.NumGoroutine is wrong if a goroutine of an earlier test
// was still on its way out when that was counted first.
func runningReceivers() int {
	buf := make([]byte, 1<<20)
	return strings.Count(string(buf[:runtime.Stack(buf, true)]), "icmpengine.(*Engine).receiver(")
}

// TestGrow checks opening more sockets, with real ones. The governor sees no
// pressure, so only the test changes the number.
func TestGrow(t *testing.T) {
	if !realICMP("udp4", "0.0.0.0") || !realICMP("udp6", "::") {
		t.Skip("needs non-privileged ICMP sockets of both families")
	}
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(8))
	const receivers = 2
	type result struct {
		err       error // of the last grow
		sockets   int   // Sockets()
		open      int   // of both families
		calls     int   // of listenPacket, after Start
		receivers int   // running
	}
	tests := []struct {
		description string
		noV6        bool                            // from Start
		before      func(call int, e *Engine) error // for the calls after Start
		grow        []int                           // each through grow, a lower number through inUse
		expected    result
	}{
		{"positive: 1 to 2, both families", false, nil, []int{2}, result{nil, 2, 4, 2, 4 * receivers}},
		{"positive: 1 to 4, both families", false, nil, []int{4}, result{nil, 4, 8, 6, 8 * receivers}},
		{"positive: IPv6 unavailable since Start", true, nil, []int{2}, result{nil, 2, 2, 1, 2 * receivers}},
		{"negative: every new open fails", false, func(int, *Engine) error { return syscall.EMFILE }, []int{2}, result{syscall.EMFILE, 1, 2, 1, 2 * receivers}},
		{"boundary: the last open of the step fails", false, func(call int, _ *Engine) error {
			if call == 6 {
				return syscall.EMFILE
			}
			return nil
		}, []int{4}, result{syscall.EMFILE, 1, 2, 6, 2 * receivers}},
		{"corner: grow, shrink, grow again", false, nil, []int{4, 1, 4}, result{nil, 4, 8, 6, 8 * receivers}},
		{"corner: grow, shrink", false, nil, []int{4, 1}, result{nil, 1, 8, 6, 8 * receivers}},
		{"corner: canceled just before the sockets are published", false, func(call int, e *Engine) error {
			if call == 2 {
				e.cancel()
			}
			return nil
		}, []int{2}, result{context.Canceled, 1, 2, 2, 0}},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			var e *Engine
			started := 0 // calls that Start made
			rec := recordOpens(t, func(call int, network string) error {
				if tc.noV6 && network == "udp6" {
					return syscall.EAFNOSUPPORT
				}
				if started == 0 || tc.before == nil {
					return nil
				}
				return tc.before(call-started, e)
			})
			e, err := New(WithAutoSockets(4), WithReceivers(receivers, receivers))
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			if err := e.Start(context.Background()); err != nil {
				t.Fatalf("Start: %v", err)
			}
			defer func() { _ = e.Close() }()
			started = rec.calls

			got := result{}
			for _, n := range tc.grow {
				if n < e.Sockets() {
					e.inUse.Store(int32(n)) //nolint:gosec // small
					continue
				}
				got.err = e.grow(n)
			}
			for i, socks := range e.sockets {
				for k := range e.Sockets() {
					if socks[k] == nil {
						t.Errorf("family %d: socket %d is in use but not open", i, k)
					}
				}
			}
			canceled := e.ctx.Err() != nil
			if !canceled {
				results, err := e.PingAll(context.Background(), 0, loopbackTargets(50, 5, 0))
				if err != nil {
					t.Errorf("PingAll: %v", err)
				}
				for _, r := range results {
					if r.Successes != 5 {
						t.Errorf("%s: %d successes, want 5", r.IP, r.Successes)
					}
				}
			}
			got.sockets, got.open, got.calls = e.Sockets(), rec.open(), rec.calls-started
			want := tc.expected
			for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
				got.receivers = runningReceivers()
				if got.receivers == want.receivers || time.Now().After(deadline) {
					break
				}
			}
			if !errors.Is(got.err, want.err) {
				t.Errorf("grow: %v, want %v", got.err, want.err)
			}
			got.err, want.err = nil, nil
			if got != want {
				t.Errorf("%+v, want %+v", got, want)
			}
			if err := e.Close(); err != nil {
				t.Errorf("Close: %v", err)
			}
			if n := rec.open(); n != 0 {
				t.Errorf("%d sockets open after Close", n)
			}
		})
	}
}

// TestPingMoves changes the number of sockets while Pings run, and checks that
// each moves to its new shard between two packets, and loses nothing. The
// engine has 4 shards and a fake responder; every reply takes 1 ms.
func TestPingMoves(t *testing.T) {
	const (
		ms      = time.Millisecond
		timeout = 100 * ms
	)
	bg := context.Background()
	type result struct {
		successes, failures int
		moves               int
		shards              []int // where each packet was, for a single Ping
	}
	// target has the shard 0 when 1 socket is in use, and this one of 4.
	target := func(shard int) netip.Addr { return inShard(shard, 4, 1)[0] }
	tests := []struct {
		description string
		target      netip.Addr
		first       int
		change      map[int]int // the number of sockets from when this packet is sent
		count       int
		pings       int
		run         func(t *testing.T, e *Engine) // meanwhile
		err         error
		expected    result
	}{
		{"positive: 1 to 4 sockets", target(2), 1, map[int]int{1: 4}, 4, 1, nil, nil, result{4, 0, 1, []int{0, 0, 2, 2}}},
		{"positive: 4 to 1", target(2), 4, map[int]int{1: 1}, 4, 1, nil, nil, result{4, 0, 1, []int{2, 2, 0, 0}}},
		{"positive: there and back", target(3), 1, map[int]int{0: 4, 2: 1}, 4, 1, nil, nil, result{4, 0, 2, []int{0, 3, 3, 0}}},
		{"negative: the address keeps its socket", target(0), 1, map[int]int{1: 4}, 4, 1, nil, nil, result{4, 0, 0, []int{0, 0, 0, 0}}},
		{"boundary: changed after the last packet", target(2), 1, map[int]int{3: 4}, 4, 1, nil, nil, result{4, 0, 0, []int{0, 0, 0, 0}}},
		{"boundary: changed before the first packet", target(2), 4, nil, 2, 1, nil, nil, result{2, 0, 0, []int{2, 2}}},
		{
			"corner: another Ping to the address has not moved yet", target(2), 1, map[int]int{1: 4}, 4, 1,
			func(t *testing.T, e *Engine) {
				// Its one packet times out in shard 0 long after the other has moved.
				ps := pingSend{addr: target(2), proto: proto4, timeout: timeout, sink: newPingSink()}
				if err := e.registerPing(&ps); err != nil {
					t.Errorf("registerPing: %v", err)
					return
				}
				defer e.finishPing(&ps)
				ps.base = 9999
				if st, _, err := e.sendPacket(&ps, 1000, false); st != sendOK || err != nil {
					t.Errorf("sendPacket = %v, %v", st, err)
				}
				start := time.Now()
				if r := <-ps.sink.results; r.outcome != resultFailed || r.Pkt != 1000 || time.Since(start) != timeout {
					t.Errorf("%+v after %v, want packet 1000 to fail after %v", r, time.Since(start), timeout)
				}
			},
			nil, result{4, 0, 1, []int{0, 0, 2, 2}},
		},
		{"corner: 5 Pings to one address", target(2), 1, map[int]int{1: 4}, 4, 5, nil, nil, result{20, 0, 5, nil}},
		{
			"corner: a second reply to a packet from before the move", target(2), 1, map[int]int{0: 4}, 2, 1,
			func(t *testing.T, e *Engine) {
				time.Sleep(ms + ms/2) // packet 1 is outstanding, in shard 2
				for seq := range sequence(2) {
					e.handleBatch(e.shards[0], []rxMsg{{b: echoReply(seq, echoHeaderLen), addr: target(2)}}, time.Now(), proto4, 0, newBatchScratch(1))
				}
			},
			nil, result{2, 0, 1, []int{0, 2}},
		},
		{"corner: the engine closes during the move", target(2), 1, map[int]int{0: 4}, 4, 1, nil, context.Canceled, result{1, 0, 1, []int{0}}},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var e *Engine
				e = quietEngine(t, func(_ netip.Addr, i int) (time.Duration, bool) {
					if n := tc.change[i]; n > 0 {
						e.inUse.Store(int32(n)) //nolint:gosec // small
					}
					return ms, i < 1000
				}, WithSockets(4), WithTimeout(timeout))
				defer func() { _ = e.Close() }()
				e.seqNext.Store(0)
				e.inUse.Store(int32(tc.first)) //nolint:gosec // small
				var got result
				var moves atomic.Int64
				e.onMove = func() {
					moves.Add(1)
					if tc.err != nil {
						e.cancel()
					}
				}
				var wg sync.WaitGroup
				results := make([]Result, tc.pings)
				if tc.run != nil {
					wg.Go(func() { tc.run(t, e) })
					synctest.Wait()
				}
				for i := range results {
					wg.Go(func() {
						r, err := e.Ping(bg, tc.target, tc.count, 0, PayloadSize(0))
						if !errors.Is(err, tc.err) {
							t.Errorf("Ping: %v, want %v", err, tc.err)
						}
						results[i] = r
					})
				}
				time.Sleep(ms / 2)
				for range tc.expected.shards {
					for i, s := range e.shards {
						s.mu.Lock()
						for _, p := range s.queue.(*daryExpiry).h {
							if p.pkt < 1000 {
								got.shards = append(got.shards, i)
								break
							}
						}
						s.mu.Unlock()
					}
					time.Sleep(ms)
				}
				wg.Wait()
				for _, r := range results {
					got.successes += r.Successes
					got.failures += r.Failures
				}
				got.moves = int(moves.Load())
				if got.successes != tc.expected.successes || got.failures != tc.expected.failures || got.moves != tc.expected.moves || !slices.Equal(got.shards, tc.expected.shards) {
					t.Errorf("%+v, want %+v", got, tc.expected)
				}
				if tc.err != nil {
					_ = e.Close()
					for i, s := range e.shards {
						if len(s.active) != 0 || s.queue.len() != 0 {
							t.Errorf("shard %d: %d active, %d entries", i, len(s.active), s.queue.len())
						}
					}
					return
				}
				time.Sleep(2 * timeout)
				synctest.Wait()
				checkShardsEmpty(t, e)
			})
		})
	}
}

// TestMoveRaces has many Pings run while the number of sockets changes every
// millisecond. It is meant for the race detector; the clock is synctest's.
func TestMoveRaces(t *testing.T) {
	const pings, count, ms = 200, 50, time.Millisecond
	tests := []struct {
		description string
		closeAfter  time.Duration // 0: when the Pings have ended
		expected    int           // successes
	}{
		{"positive: 200 Pings, all answered", 0, pings * count},
		{"corner: Close during the moves", 10 * ms, -1},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				e := quietEngine(t, func(a netip.Addr, _ int) (time.Duration, bool) {
					return time.Duration(a.As4()[3]%7+1) * ms / 3, true
				}, WithSockets(4))
				var moves atomic.Int64
				e.onMove = func() { moves.Add(1) }
				var wg sync.WaitGroup
				var successes atomic.Int64
				for i := range pings {
					wg.Go(func() {
						r, err := e.Ping(context.Background(), benchAddr(i/2), count, 0) // two to an address
						if (err != nil) != (tc.closeAfter > 0) || r.Failures != 0 {
							t.Errorf("target %d: %d failures, %v", i, r.Failures, err)
						}
						successes.Add(int64(r.Successes))
					})
				}
				stop := make(chan struct{})
				var flipping sync.WaitGroup
				flipping.Go(func() {
					for i := 0; ; i++ {
						select {
						case <-stop:
							return
						case <-time.After(ms):
							e.inUse.Store([]int32{1, 2, 4, 3, 1, 4}[i%6])
						}
					}
				})
				if tc.closeAfter > 0 {
					time.Sleep(tc.closeAfter)
					_ = e.Close()
				}
				wg.Wait()
				close(stop)
				flipping.Wait()
				if got := int(successes.Load()); tc.expected >= 0 && got != tc.expected {
					t.Errorf("%d successes, want %d", got, tc.expected)
				}
				if moves.Load() < pings {
					t.Errorf("only %d moves", moves.Load())
				}
				time.Sleep(time.Hour)
				synctest.Wait()
				for i, s := range e.shards {
					s.mu.Lock()
					if len(s.active) != 0 || s.queue.len() != 0 {
						t.Errorf("shard %d: %d active, %d entries", i, len(s.active), s.queue.len())
					}
					s.mu.Unlock()
				}
				_ = e.Close()
			})
		})
	}
}

// TestGrowLoopback grows and shrinks a real engine during Pings.
func TestGrowLoopback(t *testing.T) {
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(max(4, runtime.GOMAXPROCS(0))))
	tests := []struct {
		description string
		change      []int // the number of sockets, 20 ms apart
		expected    int   // successes
	}{
		{"positive: 1 to 4 to 1 during 50 targets x 100 packets", []int{4, 1}, 5000},
		{"corner: changed 40 times", slices.Repeat([]int{2, 4, 1, 3}, 10), 5000},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			e, _ := startSockets(t, netip.MustParseAddr("127.0.0.1"), WithAutoSockets(4))
			defer func() { _ = e.Close() }()
			var moves atomic.Int64
			e.onMove = func() { moves.Add(1) }
			var wg sync.WaitGroup
			wg.Go(func() {
				gap := 80 * time.Millisecond / time.Duration(len(tc.change))
				for _, n := range tc.change {
					time.Sleep(gap / 2)
					if err := e.grow(n); err != nil { // lower numbers too: nothing to open
						t.Errorf("grow: %v", err)
					}
					time.Sleep(gap / 2)
				}
			})
			results, err := e.PingAll(context.Background(), 0, loopbackTargets(50, 100, time.Millisecond))
			wg.Wait()
			if err != nil {
				t.Errorf("PingAll: %v", err)
			}
			got := 0
			for _, r := range results {
				got += r.Successes
			}
			if got != tc.expected || e.RejectedReplies() != 0 || e.LateReplies() != 0 {
				t.Errorf("%d successes, %d rejected, %d late; want %d, 0, 0", got, e.RejectedReplies(), e.LateReplies(), tc.expected)
			}
			if moves.Load() == 0 {
				t.Error("no Ping moved")
			}
		})
	}
}

// TestCloseDuringGrow closes an engine while it opens sockets, many times.
func TestCloseDuringGrow(t *testing.T) {
	if !realICMP("udp4", "0.0.0.0") {
		t.Skip("needs non-privileged ICMP sockets")
	}
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(max(4, runtime.GOMAXPROCS(0))))
	tests := []struct {
		description string
		repeats     int
		expected    int // sockets and goroutines left
	}{
		{"corner: Close during growth, 200 times", 200, 0},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			rec := recordOpens(t, nil)
			before := runtime.NumGoroutine()
			for i := range tc.repeats {
				e, err := New(WithAutoSockets(4))
				if err != nil {
					t.Fatalf("New: %v", err)
				}
				if err := e.Start(context.Background()); err != nil {
					t.Fatalf("Start: %v", err)
				}
				// As the governor does, so that Close waits for it.
				e.governorWG.Add(1)
				go func() {
					defer e.governorWG.Done()
					if err := e.grow(4); err != nil && !errors.Is(err, context.Canceled) {
						t.Errorf("grow: %v", err)
					}
				}()
				time.Sleep(time.Duration(i%50) * 2 * time.Microsecond)
				start := time.Now()
				if err := e.Close(); err != nil {
					t.Errorf("Close: %v", err)
				}
				if d := time.Since(start); d > 800*time.Millisecond { // the read deadline is 1 s
					t.Fatalf("Close took %v", d)
				}
			}
			if n := rec.open(); n != tc.expected {
				t.Errorf("%d sockets open, want %d", n, tc.expected)
			}
			for deadline := time.Now().Add(5 * time.Second); runtime.NumGoroutine()-before > tc.expected; time.Sleep(time.Millisecond) {
				if time.Now().After(deadline) {
					t.Fatalf("%d goroutines, %d before", runtime.NumGoroutine(), before)
				}
			}
		})
	}
}

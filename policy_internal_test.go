package icmpengine

import (
	"context"
	"log/slog"
	"math"
	"runtime"
	"slices"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/net/icmp"
)

// TestPolicy checks when the policy grows and shrinks. The standing
// queues are per socket, for as many sockets as there are at each sample.
func TestPolicy(t *testing.T) {
	const (
		tick = governorTick
		tiny = 1e-6
		busy = 100_000 // packets per second
	)
	// steps are samples that are alike.
	type steps struct {
		n           int
		interval    time.Duration
		send, reply float64
		rate        float64
		active      int
	}
	pressed := func(n int) steps {
		return steps{n: n, interval: tick, send: 1087, reply: 4, rate: busy, active: 1000}
	}
	at := func(n int, interval time.Duration, rate float64) steps {
		return steps{n: n, interval: interval, send: 1, reply: 1, rate: rate, active: 1000}
	}
	start := func(limit int, grownFrom ...int) *policy { // the last is the present number
		p := newPolicy(limit)
		for _, n := range grownFrom[1:] {
			p.grow(n, busy)
		}
		return p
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
			all = append(all, quiet(min(probeFirst<<i, probeMost), 1, 1), pressed(2))
		}
		return append(all, after...)
	}
	const sec = time.Second
	// failed has just failed to grow.
	failed := func() *policy {
		p := start(4, 1)
		p.grow(2, busy)
		p.growFailed()
		return p
	}
	type result struct{ sockets, changes int }
	one := func() *policy { return start(4, 1) }
	two := func() *policy { return start(4, 1, 2) }
	four := func() *policy { return start(4, 1, 2, 4) }
	from := func(limit int, grownFrom ...int) func() *policy {
		return func() *policy { return start(limit, grownFrom...) }
	}
	tests := []struct {
		description string
		policy      func() *policy
		samples     []steps
		expected    result
	}{
		{"positive: 1,087 waiting to be sent, for 2 samples", one, []steps{pressed(2)}, result{2, 1}},
		{"positive: 10,000 replies waiting and 5 to be sent, for 2 samples", one, []steps{{2, tick, 5, 10_000, busy, 1000}}, result{2, 1}},
		{"positive: the pressure lasts 4 samples", one, []steps{pressed(4)}, result{4, 2}},
		{"positive: 4 sockets, below half of the rate for 10 s", four, []steps{at(40, tick, busy/2-1000)}, result{2, 1}},
		{"negative: short queues of both kinds", one, []steps{{100, tick, 7, 60, busy, 1000}}, result{1, 0}},
		{"negative: one sample of pressure, then none", one, []steps{pressed(1), at(1, tick, busy), pressed(1), at(1, tick, busy)}, result{1, 0}},
		{"negative: pressure from a single address", one, []steps{{100, tick, 1087, 10_000, busy, 1}}, result{1, 0}},
		{"boundary: exactly 8 to be sent", one, []steps{{100, tick, growSendQueue, 0, busy, 1000}}, result{1, 0}},
		{"boundary: just above 8 to be sent", one, []steps{{2, tick, growSendQueue + tiny, 0, busy, 1000}}, result{2, 1}},
		{"boundary: exactly 64 replies", one, []steps{{100, tick, 0, growReplyQueue, busy, 1000}}, result{1, 0}},
		{"boundary: just above 64 replies", one, []steps{{2, tick, 0, growReplyQueue + tiny, busy, 1000}}, result{2, 1}},
		{"boundary: 3 addresses are too few for 2 sockets", one, []steps{{100, tick, 1087, 0, busy, 3}}, result{1, 0}},
		{"boundary: 4 addresses are enough for 2 sockets", one, []steps{{10, tick, 1087, 0, busy, 4}}, result{2, 1}},
		{"boundary: already at the maximum", four, []steps{pressed(100)}, result{4, 0}},
		{"boundary: the maximum is 1", from(1, 1), []steps{pressed(100)}, result{1, 0}},
		{"boundary: from 1 to 64, the most there can be", from(64, 1), []steps{pressed(100)}, result{64, 6}},
		{"boundary: exactly half of the rate for 10 s", four, []steps{at(40, tick, busy/2)}, result{4, 0}},
		{"boundary: a low rate for one sample less than 10 s", four, []steps{at(39, tick, 0)}, result{4, 0}},
		{"corner: the maximum is 3", from(3, 1), []steps{pressed(100)}, result{3, 2}},
		{"corner: the maximum is 3, and the load ends", from(3, 1, 2, 3), []steps{at(40, tick, 0)}, result{2, 1}},
		{"corner: a low rate for 9 s, a busy sample, and low again for 9 s", four, []steps{at(36, tick, 0), at(1, tick, busy), at(36, tick, 0)}, result{4, 0}},
		{"corner: the rate swings between 60 and 100 %", four, slices.Repeat([]steps{at(1, tick, 0.6*busy), at(1, tick, busy)}, 50), result{4, 0}},
		{"corner: pressure, 59 s after a failure to grow", failed, []steps{at(1, 58500*time.Millisecond, busy), pressed(2)}, result{1, 0}},
		{"corner: pressure, 60 s after a failure to grow", failed, []steps{at(1, 59500*time.Millisecond, busy), pressed(2)}, result{2, 1}},
		{"corner: a sample over no time", one, []steps{pressed(1), {5, 0, 1087, 0, 0, 1000}, {5, -tick, 1087, 0, 0, 1000}}, result{1, 0}},
		{"positive: grown by chance: short queues for 30 s, at the same rate", two, []steps{quiet(30*sec, 1, 1)}, result{1, 1}},
		{"positive: the same from 4 sockets, for a minute", four, []steps{quiet(60*sec, 1, 1)}, result{1, 2}},
		{"negative: the packets to be sent would be too many for 1 socket", two, []steps{quiet(120*sec, 2.1, 0)}, result{2, 0}},
		{"negative: the replies would be too many for 1 socket", two, []steps{quiet(120*sec, 0, 16.1)}, result{2, 0}},
		{"boundary: short queues for one sample less than 30 s", two, []steps{quiet(30*sec-tick, 1, 1)}, result{2, 0}},
		{"boundary: queues of exactly half the limits on 1 socket", two, []steps{quiet(30*sec, growSendQueue/4, growReplyQueue/4)}, result{1, 1}},
		{"corner: some long queues, but short on average", two, slices.Repeat([]steps{quiet(9*tick, 1, 1), quiet(tick, 10, 1)}, 12), result{1, 1}},
		{"corner: that was wrong: the next try is after 60 s, not sooner", two, []steps{quiet(30*sec, 1, 1), pressed(2), quiet(60*sec-tick, 1, 1)}, result{2, 2}},
		{"corner: and then it comes", two, []steps{quiet(30*sec, 1, 1), pressed(2), quiet(60*sec, 1, 1)}, result{1, 3}},
		{"corner: pressure long after a try does not make the next one later", two, []steps{quiet(30*sec, 1, 1), at(40, tick, busy), pressed(2), quiet(30*sec, 1, 1)}, result{1, 3}},
		{"boundary: after 6 wrong tries, the next is after 16 minutes", two, wrong(6, quiet(16*time.Minute-tick, 1, 1)), result{2, 12}},
		{"corner: it never waits longer than that", two, wrong(6, quiet(16*time.Minute, 1, 1)), result{1, 13}},
		{"corner: another load starts from 30 s again", two, []steps{quiet(30*sec, 1, 1), pressed(2), at(40, tick, 0), pressed(2), quiet(30*sec, 1, 1)}, result{1, 5}},
		{"corner: no Ping active for 20 s", four, []steps{{20, governorIdle, 0, 0, 0, 0}}, result{1, 2}},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			p := tc.policy()
			sockets, changes := p.sockets, 0
			for _, step := range tc.samples {
				for range step.n {
					n := float64(sockets)
					next := p.next(pressureSample{
						interval: step.interval, active: step.active,
						packets:   uint64(max(step.rate*step.interval.Seconds(), 0)),
						sendQueue: step.send * n, replyQueue: step.reply * n,
					})
					if next != sockets {
						changes++
					}
					sockets = next
				}
			}
			if got := (result{sockets, changes}); got != tc.expected {
				t.Errorf("%+v, want %+v", got, tc.expected)
			}
		})
	}
}

func TestTrial(t *testing.T) {
	// again is a try with fewer sockets, and a growth so long after it.
	again := func(after time.Duration) func(*trial) {
		return func(tr *trial) { tr.shrunk(); tr.pass(after); tr.grew() }
	}
	times := func(n int, f func(*trial)) func(*trial) {
		return func(tr *trial) {
			for range n {
				f(tr)
			}
		}
	}
	tests := []struct {
		description string
		run         func(*trial)
		expected    time.Duration // until the next try
	}{
		{"positive: the first", func(*trial) {}, 30 * time.Second},
		{"positive: the last one was wrong", again(time.Second), time.Minute},
		{"negative: it was right", func(tr *trial) { tr.shrunk(); tr.pass(time.Hour) }, 30 * time.Second},
		{"negative: a growth without a try before it", (*trial).grew, 30 * time.Second},
		{"boundary: grown again just before 10 s", again(probeRegret - 1), time.Minute},
		{"boundary: grown again after 10 s", again(probeRegret), 30 * time.Second},
		{"boundary: 5 wrong ones", times(5, again(time.Second)), 16 * time.Minute},
		{"corner: 6 wrong ones, never more", times(6, again(time.Second)), 16 * time.Minute},
		{"corner: 100 wrong ones", times(100, again(time.Second)), 16 * time.Minute},
		{"corner: two growths after one try count once", func(tr *trial) { again(time.Second)(tr); tr.grew() }, time.Minute},
		{"corner: another load after wrong ones", func(tr *trial) { times(6, again(time.Second))(tr); *tr = newTrial() }, 30 * time.Second},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			tr := newTrial()
			tc.run(&tr)
			if tr.wait != tc.expected {
				t.Errorf("next try after %v, want %v", tr.wait, tc.expected)
			}
		})
	}
}

// socketRate is how many packets per second a socket of modelLoad can send.
const socketRate = 110_000

// modelLoad is a simple load on an engine that sends nothing. A socket sends
// socketRate packets a second, and what is offered beyond that waits to be sent.
// Every packet sent is answered, and the reply is read at once.
type modelLoad struct {
	active int                            // targets
	closed bool                           // each target sends its next packet when it has a reply
	offers func(at time.Duration) float64 // packets per second, if not closed
	wait   func(at time.Duration) float64 // packets waiting apart from an overload, if set
	// backlog is what waits, up to one packet a target.
	backlog float64
}

const modelStep = time.Millisecond

// step plays modelStep of the load, at after its start.
func (m *modelLoad) step(e *Engine, at time.Duration) {
	most := socketRate * modelStep.Seconds() * float64(e.Sockets())
	var sent, waiting float64
	if m.closed {
		// One packet of each target waits, or is just being sent. A target alone
		// has a round trip of 50 µs.
		sent = min(most, float64(m.active)*modelStep.Seconds()/50e-6)
		waiting = max(float64(m.active)-1, 0)
	} else {
		m.backlog += m.offers(at) * modelStep.Seconds()
		sent = min(most, m.backlog)
		m.backlog = min(m.backlog-sent, float64(m.active))
		waiting = m.backlog
	}
	if m.wait != nil {
		waiting += m.wait(at)
	}
	s := e.shards[0]
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := len(s.active); i < m.active; i++ {
		s.active[benchAddr(i)] = 1
	}
	s.packets += uint64(math.Round(sent))
	s.waits.at(time.Now()).send += time.Duration(waiting * float64(modelStep))
}

// TestPolicyLoads runs the policy in the real governor, over modelLoad, in
// synctest's time.
func TestPolicyLoads(t *testing.T) {
	const second = time.Second
	steady := func(rate float64) func(time.Duration) float64 {
		return func(time.Duration) float64 { return rate }
	}
	// bunches is what row S1 of the load test showed for a light load: 60
	// packets wait for 8 ms of every 40.
	bunches := func(at time.Duration) float64 {
		if at%(40*time.Millisecond) < 8*time.Millisecond {
			return 60
		}
		return 0
	}
	// burst offers the light load of rows S1 and S2, and 16 times that in a burst.
	burst := func(on func(at time.Duration) bool) func(time.Duration) float64 {
		return func(at time.Duration) float64 {
			if on(at) {
				return 400_000
			}
			return 25_000
		}
	}
	type result struct {
		sockets  int   // at the end
		most     int   // the most there were
		warnings int64 // about sockets that cannot be opened
	}
	tests := []struct {
		description string
		load        modelLoad
		fail        bool // opening a socket fails
		took        time.Duration
		upAt        time.Duration // when a burst starts; more than 1 socket within 2 s
		changes     int           // at most
		expected    result
	}{
		{"positive: closed loop, 1,000 targets", modelLoad{active: 1000, closed: true}, false, 20 * second, 0, 2, result{4, 4, 0}},
		{"positive: S1, a burst from 30 to 60 s", modelLoad{active: 1000, wait: bunches, offers: burst(func(at time.Duration) bool { return at >= 30*second && at < 60*second })}, false, 90 * second, 30 * second, 6, result{1, 4, 0}},
		{"negative: 25k a second in bunches for 5 minutes", modelLoad{active: 1000, wait: bunches, offers: steady(25_000)}, false, 5 * time.Minute, 0, 4, result{1, 0, 0}},
		{"negative: one target, closed loop", modelLoad{active: 1, closed: true}, false, 30 * second, 0, 0, result{1, 1, 0}},
		{"boundary: 105k a second, just below one socket", modelLoad{active: 1000, offers: steady(105_000)}, false, 5 * time.Minute, 0, 4, result{1, 0, 0}},
		{"corner: S2, a burst every other 10 s", modelLoad{active: 1000, wait: bunches, offers: burst(func(at time.Duration) bool { return at/(10*second)%2 == 1 })}, false, 90 * second, 10 * second, 18, result{0, 4, 0}},
		{"corner: no socket can be opened", modelLoad{active: 1000, closed: true}, true, 150 * second, 0, 0, result{1, 1, 3}},
		{"corner: a burst after a minute without Pings", modelLoad{active: 1000, offers: func(at time.Duration) float64 {
			if at < time.Minute {
				return 0
			}
			return 400_000
		}}, false, 70 * second, time.Minute, 2, result{4, 4, 0}},
	}
	origListen, origConfigure := listenPacket, configure
	t.Cleanup(func() { listenPacket, configure = origListen, origConfigure })
	configure = func(*icmp.PacketConn, protocol, int, int, bool) error { return nil }
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(4))
			synctest.Test(t, func(t *testing.T) {
				listenPacket = func(string, string) (*icmp.PacketConn, error) {
					if tc.fail {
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
				// The first socket opens in any case.
				fail := tc.fail
				tc.fail = false
				if err := e.Start(context.Background()); err != nil {
					t.Fatalf("Start: %v", err)
				}
				tc.fail = fail
				defer func() { _ = e.Close() }()
				sockets, changes, most := e.Sockets(), 0, e.Sockets()
				load := tc.load
				for at := time.Duration(0); at < tc.took; at += modelStep {
					load.step(e, at)
					time.Sleep(modelStep)
					synctest.Wait()
					if n := e.Sockets(); n != sockets {
						t.Logf("%v: %d to %d", at, sockets, n)
						sockets = n
						changes++
						most = max(most, n)
					}
					if tc.upAt > 0 && at == tc.upAt+2*second && sockets < 2 {
						t.Errorf("still %d socket 2 s after the burst began", sockets)
					}
				}
				if changes > tc.changes {
					t.Errorf("%d changes, want at most %d", changes, tc.changes)
				}
				if tc.expected.sockets == 0 { // any number
					sockets = 0
				}
				if tc.expected.most == 0 {
					most = 0
				}
				if got := (result{sockets, most, warnings.Load()}); got != tc.expected {
					t.Errorf("%+v, want %+v", got, tc.expected)
				}
			})
		})
	}
}

func BenchmarkPolicy(b *testing.B) {
	p := newPolicy(4)
	s := pressureSample{interval: governorTick, active: 1000, packets: 25_000, sendQueue: 1000}
	b.ReportAllocs()
	for i := 0; b.Loop(); i++ {
		s.packets = uint64(i) % 50_000 //nolint:gosec // i >= 0
		p.next(s)
	}
}

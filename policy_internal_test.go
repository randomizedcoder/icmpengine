package icmpengine

import (
	"context"
	"log/slog"
	"math"
	"runtime"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/net/icmp"
)

// policyNames are the policies that the tests of all of them run.
var policyNames = []string{"queue", "standing", "climb"}

// usePolicy makes New use a policy until the test ends.
func usePolicy(t testing.TB, name string) {
	t.Helper()
	orig := autoPolicy
	t.Cleanup(func() { autoPolicy = orig })
	autoPolicy = name
}

func TestPolicyName(t *testing.T) {
	tests := []struct {
		description string
		name        string
		expected    bool // New succeeds
	}{
		{"positive: queue", "queue", true},
		{"positive: standing", "standing", true},
		{"positive: climb", "climb", true},
		{"corner: none is queue", "", true},
		{"negative: unknown", "foo", false},
		{"boundary: a capital letter", "Queue", false},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			usePolicy(t, tc.name)
			if _, err := New(WithAutoSockets(4)); (err == nil) != tc.expected {
				t.Errorf("New: %v, want success: %t", err, tc.expected)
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
	s.replies += uint64(math.Round(sent))
	wait := time.Duration(waiting * float64(modelStep))
	s.sendWait += wait
	s.waits.at(time.Now()).send += wait
}

// TestPolicies runs every policy in the real governor, over modelLoad, in
// synctest's time.
func TestPolicies(t *testing.T) {
	const second = time.Second
	// A policy that has to try to know may do so after 1, 30, 60 and 120 s.
	const climbs = 8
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
	for _, name := range policyNames {
		for _, tc := range tests {
			t.Run(name+"/"+tc.description, func(t *testing.T) {
				usePolicy(t, name)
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
					limit := tc.changes
					if name == "climb" && tc.took == 5*time.Minute {
						limit = climbs
					}
					if changes > limit {
						t.Errorf("%d changes, want at most %d", changes, limit)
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
}

func BenchmarkPolicy(b *testing.B) {
	for _, name := range policyNames {
		b.Run(name, func(b *testing.B) {
			p, err := newPolicy(name, 4)
			if err != nil {
				b.Fatal(err)
			}
			s := pressureSample{interval: governorTick, active: 1000, packets: 25_000, sendWait: time.Minute}
			b.ReportAllocs()
			for i := 0; b.Loop(); i++ {
				s.packets = uint64(i) % 50_000 //nolint:gosec // i >= 0
				p.next(s)
			}
		})
	}
}

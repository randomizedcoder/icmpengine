package icmpengine

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"runtime"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/net/icmp"
)

// TestPolicySlowSends checks when slow sends make the policy grow. The queues are short and
// the buffers empty unless a step says otherwise.
func TestPolicySlowSends(t *testing.T) {
	const tick, sec = governorTick, time.Second
	type step func(p *policy)
	looks := func(late bool, n, active int) step {
		return func(p *policy) {
			for range n {
				p.sent(late, active)
			}
		}
	}
	slow := func(n int) step { return looks(true, n, 1000) }
	calm := looks(false, 1, 1000)
	sample := func(rate float64, d time.Duration) step {
		return func(p *policy) {
			for ; d > 0; d -= tick {
				p.next(pressureSample{interval: tick, active: 1000, packets: uint64(rate * tick.Seconds())})
			}
		}
	}
	full := func(p *policy) { p.looked(bufferLook{fill: 0.5, used: 1 << 24, known: true}, 1000) }
	failed := func(p *policy) { p.growFailed() }
	repeat := func(n int, steps ...step) step {
		return func(p *policy) {
			for range n {
				for _, s := range steps {
					s(p)
				}
			}
		}
	}
	type result struct {
		sockets int
		trial   time.Duration // the wait until the next try
	}
	tests := []struct {
		description string
		limit       int
		steps       []step
		expected    result
	}{
		{"positive: 1 socket", 4, []step{slow(slowLooks)}, result{2, 30 * sec}},
		{"positive: 2 sockets, settled", 4, []step{slow(slowLooks), calm, slow(slowLooks)}, result{4, 30 * sec}},
		{"positive: back to 2 open sockets after a try with 1", 4, []step{slow(slowLooks), calm, sample(25_000, 30*sec), slow(slowLooks)}, result{2, 60 * sec}},
		{"positive: a burst, then the light load for 10 s", 4, []step{sample(25_000, tick), slow(slowLooks), sample(250_000, sec), sample(25_000, 10*sec)}, result{1, 30 * sec}},
		{"positive: back to open sockets needs no more addresses", 4, []step{slow(slowLooks), calm, sample(25_000, 30*sec), looks(true, slowLooks, 1)}, result{2, 60 * sec}},
		{"negative: one look too few, then none", 4, []step{slow(slowLooks - 1), calm}, result{1, 30 * sec}},
		{"negative: never slow for 10 minutes", 4, []step{repeat(2400, calm, sample(25_000, tick))}, result{1, 30 * sec}},
		{"negative: a single active address", 4, []step{looks(true, 100, 1)}, result{1, 30 * sec}},
		{"boundary: one look too few", 4, []step{slow(slowLooks - 1)}, result{1, 30 * sec}},
		{"boundary: 3 addresses", 4, []step{looks(true, 100, 3)}, result{1, 30 * sec}},
		{"boundary: 4 addresses", 4, []step{looks(true, slowLooks, 4)}, result{2, 30 * sec}},
		{"boundary: 4 sockets already", 4, []step{slow(slowLooks), calm, slow(slowLooks), calm, slow(100)}, result{4, 30 * sec}},
		{"boundary: the maximum is 1", 1, []step{slow(100)}, result{1, 30 * sec}},
		{"boundary: slow all the time, just before 1 s", 4, []step{slow(slowLooks), sample(25_000, sec-tick), slow(100)}, result{2, 30 * sec}},
		{"boundary: slow all the time, after 1 s", 4, []step{slow(slowLooks), sample(25_000, sec), slow(slowLooks)}, result{4, 30 * sec}},
		{"corner: slow and calm in turns", 4, []step{repeat(100, slow(slowLooks-1), calm)}, result{1, 30 * sec}},
		{"corner: a full buffer while slow sends settle", 4, []step{slow(slowLooks), func(p *policy) { p.looked(bufferLook{known: true}, 1000) }, slow(1), full}, result{4, 30 * sec}},
		{"corner: empty buffers do not settle slow sends", 4, []step{slow(slowLooks), func(p *policy) { p.looked(bufferLook{known: true}, 1000) }, slow(100)}, result{2, 30 * sec}},
		{"corner: a full buffer and slow sends at once", 4, []step{slow(slowLooks - 1), full, slow(slowLooks)}, result{2, 30 * sec}},
		{"corner: slow sends and then a full buffer at once", 4, []step{slow(slowLooks), full}, result{2, 30 * sec}},
		{"corner: the sockets could not be opened, 59 s ago", 4, []step{slow(slowLooks), failed, sample(25_000, 59*sec), slow(100)}, result{1, 30 * sec}},
		{"corner: 60 s ago", 4, []step{slow(slowLooks), failed, sample(25_000, 60*sec), slow(slowLooks)}, result{2, 30 * sec}},
		{"corner: the maximum is 3", 3, []step{slow(slowLooks), calm, slow(slowLooks)}, result{3, 30 * sec}},
		{"corner: looks from before a growth by the queue do not count", 4, []step{slow(slowLooks - 1), func(p *policy) {
			for range growSamples {
				p.next(pressureSample{interval: tick, active: 1000, packets: 1000, sendQueue: 1000})
			}
		}, slow(100)}, result{2, 30 * sec}},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			p := newPolicy(tc.limit)
			for _, s := range tc.steps {
				s(p)
			}
			if got := (result{p.sockets, p.trial.wait}); got != tc.expected {
				t.Errorf("%+v, want %+v", got, tc.expected)
			}
		})
	}
}

// TestSlowSends checks which writes tell the governor, in synctest's time.
func TestSlowSends(t *testing.T) {
	const ms = time.Millisecond
	broken := errors.New("broken")
	type result struct{ seen, signal bool }
	tests := []struct {
		description string
		takes       []time.Duration // each write of the packet
		errs        []error         // and what it returns
		packets     int
		expected    result
	}{
		{"positive: longer than the limit", []time.Duration{2 * slowSend}, []error{nil}, 1, result{true, true}},
		{"negative: 1 ms", []time.Duration{ms}, []error{nil}, 1, result{false, false}},
		{"boundary: exactly the limit", []time.Duration{slowSend}, []error{nil}, 1, result{false, false}},
		{"boundary: 1 ns more", []time.Duration{slowSend + 1}, []error{nil}, 1, result{true, true}},
		{"corner: 1,000 of them, and nobody listens", []time.Duration{2 * slowSend}, []error{nil}, 1000, result{true, true}},
		{"corner: the write fails", []time.Duration{2 * slowSend}, []error{broken}, 1, result{true, true}},
		{"corner: a stale error, and both writes together are too long", []time.Duration{slowSend, ms}, []error{syscall.EHOSTUNREACH, nil}, 1, result{true, true}},
	}
	orig := writePacket
	t.Cleanup(func() { writePacket = orig })
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				e := unopenedEngine(t, WithSockets(1))
				writes := 0
				writePacket = func(*icmp.PacketConn, []byte, *net.UDPAddr) error {
					i := writes % len(tc.takes)
					writes++
					time.Sleep(tc.takes[i])
					return tc.errs[i]
				}
				addr := netip.MustParseAddr("127.0.0.1")
				ps := pingSend{addr: addr, proto: proto4, timeout: time.Hour, wire: echoHeaderLen, sink: newPingSink(), shard: e.shards[0], pkt: newEchoPacket(1, proto4, 0)}
				for i := range tc.packets {
					ps.loopStart = time.Now()
					_, _, _ = e.sendPacket(&ps, i, false)
					e.shards[0].mu.Lock()
					e.shards[0].queue.removeEntry(&ps.pending)
					e.shards[0].mu.Unlock()
				}
				if got := (result{e.slow.seen.Load(), len(e.slow.wake) == 1}); got != tc.expected {
					t.Errorf("%+v, want %+v", got, tc.expected)
				}
				if got := e.slow.take(); got != tc.expected.seen || e.slow.seen.Load() || len(e.slow.wake) != 0 {
					t.Errorf("take: %t, want %t, and nothing left", got, tc.expected.seen)
				}
				// A signal that was not taken yet must not hold up a Ping.
				e.slow.wake <- struct{}{}
				e.slow.tell()
				_ = e.Close()
			})
		})
	}
}

// TestGovernorWakes checks how soon the governor grows after slow sends begin, and how often
// it looks, in synctest's time.
func TestGovernorWakes(t *testing.T) {
	const (
		ms    = time.Millisecond
		never = time.Duration(-1)
		// A look more than needed, as one can come at the time of a sample.
		soon = (slowLooks + 1) * watchTick
	)
	always := func(time.Duration) bool { return true }
	type result struct {
		sockets  int
		soon     bool // the first growth
		warnings int64
	}
	tests := []struct {
		description string
		limit       int
		after       time.Duration // the start, when the event comes; a sample is each 250 ms
		idle        bool          // no Ping before the event
		slow        func(since time.Duration) bool
		fails       bool
		took        time.Duration
		looks       [2]int // the least and the most, in took
		expected    result
	}{
		{"positive: 10 ms after a sample", 4, 1010 * ms, false, func(since time.Duration) bool { return since < soon }, false, 200 * ms, [2]int{2, 25}, result{2, true, 0}},
		{"positive: the first Pings after a minute without any", 2, 60*time.Second + 300*ms, true, always, false, 200 * ms, [2]int{2, 5}, result{2, true, 0}},
		{"negative: no slow sends for 10 s", 4, 1010 * ms, false, func(time.Duration) bool { return false }, false, 10 * time.Second, [2]int{39, 41}, result{1, false, 0}},
		{"negative: held up once: slow sends for 5 ms", 4, 1010 * ms, false, func(since time.Duration) bool { return since < 5*ms }, false, 10 * time.Second, [2]int{39, 43}, result{1, false, 0}},
		{"boundary: slow sends for one look too few: the wake-up is no look", 4, 1010 * ms, false, func(since time.Duration) bool { return since < (slowLooks-2)*watchTick+5*ms }, false, 10 * time.Second, [2]int{39, 44}, result{1, false, 0}},
		{"corner: the same, just before a sample, which looks as well", 4, 1249 * ms, false, func(since time.Duration) bool { return since < (slowLooks-2)*watchTick+5*ms }, false, 10 * time.Second, [2]int{39, 44}, result{1, false, 0}},
		{"boundary: at the maximum: only the samples", 2, 1010 * ms, false, always, false, 10 * time.Second, [2]int{39, 44}, result{2, true, 0}},
		{"corner: no socket can be opened; a slow send every 7 ms", 4, 1010 * ms, false, func(since time.Duration) bool { return since%(7*ms) == 0 }, true, 130 * time.Second, [2]int{12_900, 13_700}, result{1, false, 3}},
		{"corner: just before a sample", 4, 1248 * ms, false, func(since time.Duration) bool { return since < soon }, false, 200 * ms, [2]int{2, 25}, result{2, true, 0}},
	}
	origListen, origConfigure := listenPacket, configure
	t.Cleanup(func() { listenPacket, configure = origListen, origConfigure })
	configure = func(*icmp.PacketConn, protocol, int, int, bool) error { return nil }
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(4))
			synctest.Test(t, func(t *testing.T) {
				var looks, warnings atomic.Int64
				var fails atomic.Bool
				listenPacket = func(string, string) (*icmp.PacketConn, error) {
					if fails.Load() {
						return nil, syscall.EMFILE
					}
					return new(icmp.PacketConn), nil
				}
				fakeBuffers(t, func(_ protocol, i int) (bufferState, bool) {
					if i == 0 {
						looks.Add(1)
					}
					return bufferState{0, 1000, 0}, true
				})
				e, err := New(WithAutoSockets(tc.limit), WithReceivers(0, 1), WithIPv6(false), WithKernelTimestamps(false),
					WithLogger(slog.New(countingHandler{msg: "opening more sockets", n: &warnings})))
				if err != nil {
					t.Fatalf("New: %v", err)
				}
				e.policy.trial.wait = time.Hour
				if err := e.Start(context.Background()); err != nil {
					t.Fatalf("Start: %v", err)
				}
				fails.Store(tc.fails)
				setActive := func() {
					e.shards[0].mu.Lock()
					defer e.shards[0].mu.Unlock()
					for i := range 100 {
						e.shards[0].active[benchAddr(i)] = 1
					}
				}
				if !tc.idle {
					setActive()
				}
				time.Sleep(tc.after)
				setActive()
				looks.Store(0)
				grew := never
				for since := time.Duration(0); since < tc.took; since += ms {
					if tc.slow(since) {
						e.slow.tell()
					}
					time.Sleep(ms)
					synctest.Wait()
					if grew == never && e.Sockets() > 1 {
						grew = since
					}
				}
				got := result{e.Sockets(), grew != never && grew <= soon, warnings.Load()}
				if got != tc.expected {
					t.Errorf("%+v (after %v), want %+v", got, grew, tc.expected)
				}
				if n := int(looks.Load()); n < tc.looks[0] || n > tc.looks[1] {
					t.Errorf("%d looks, want %d to %d", n, tc.looks[0], tc.looks[1])
				}
				_ = e.Close()
			})
		})
	}
}

// TestSampleWhenWoken checks that a signal does not put off a sample, and that Close at any
// moment of the wake-up leaves no goroutine, which synctest would report.
func TestSampleWhenWoken(t *testing.T) {
	const ms = time.Millisecond
	tests := []struct {
		description string
		signal      time.Duration // before the sample
		closeAfter  time.Duration // the signal; 0: at the end
		expected    bool          // the sample came on time
	}{
		{"positive: a signal long before it", 100 * ms, 0, true},
		{"boundary: 1 ms before it", ms, 0, true},
		{"corner: Close with the signal", 100 * ms, 1, false},
		{"corner: Close at the look after it", 100 * ms, watchTick, false},
	}
	origListen, origConfigure := listenPacket, configure
	t.Cleanup(func() { listenPacket, configure = origListen, origConfigure })
	listenPacket = func(string, string) (*icmp.PacketConn, error) { return new(icmp.PacketConn), nil }
	configure = func(*icmp.PacketConn, protocol, int, int, bool) error { return nil }
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(4))
			synctest.Test(t, func(t *testing.T) {
				fakeBuffers(t, func(protocol, int) (bufferState, bool) { return bufferState{0, 1000, 0}, true })
				e, err := New(WithAutoSockets(4), WithReceivers(0, 1), WithIPv6(false), WithKernelTimestamps(false))
				if err != nil {
					t.Fatalf("New: %v", err)
				}
				if err := e.Start(context.Background()); err != nil {
					t.Fatalf("Start: %v", err)
				}
				s := e.shards[0]
				s.mu.Lock()
				s.active[benchAddr(0)] = 1
				s.mu.Unlock()
				time.Sleep(4*governorTick - tc.signal)
				s.mu.Lock()
				s.packets = 1 // a sample takes it
				s.mu.Unlock()
				e.slow.tell()
				if tc.closeAfter > 0 {
					if tc.closeAfter > 1 {
						time.Sleep(tc.closeAfter)
					}
					_ = e.Close()
				}
				time.Sleep(tc.signal)
				synctest.Wait()
				s.mu.Lock()
				got := s.packets == 0
				s.mu.Unlock()
				if got != tc.expected {
					t.Errorf("sampled on time: %t, want %t", got, tc.expected)
				}
				_ = e.Close()
			})
		})
	}
}

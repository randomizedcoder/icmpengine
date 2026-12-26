package icmpengine

import (
	"context"
	"log/slog"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/net/icmp"
)

// fakeBuffers makes the one engine that a test uses from now on read the state of its
// receive buffers from state, given the family and the index of the socket. nil knows
// nothing, for any number of engines.
func fakeBuffers(t testing.TB, state func(p protocol, index int) (bufferState, bool)) {
	t.Helper()
	orig := newBufferReader
	t.Cleanup(func() { newBufferReader = orig })
	next := map[protocol]int{}
	newBufferReader = func(_ *icmp.PacketConn, p protocol) bufferReader {
		if state == nil {
			return func() (bufferState, bool) { return bufferState{}, false }
		}
		i := next[p] // they are made in the order of their index
		next[p]++
		return func() (bufferState, bool) { return state(p, i) }
	}
}

// TestWatch checks when the governor goes back to 2 sockets as a receive buffer gets too
// full, in synctest's time. Pressure in the first second makes it grow to 2, and after 30
// s of calm it tries 1, if the row does not prevent that. What happens then is given in
// time from that step.
func TestWatch(t *testing.T) {
	const (
		ms    = time.Millisecond
		never = time.Duration(-1)
		size  = 1000
	)
	type result struct {
		sockets int
		back    time.Duration // after the event, to go back; never: it did not
	}
	// fills gives the state from the event on; before it, the buffers are empty.
	constant := func(used, drops uint32) func(protocol, int, time.Duration) (bufferState, bool) {
		return func(protocol, int, time.Duration) (bufferState, bool) {
			return bufferState{used, size, drops}, true
		}
	}
	tests := []struct {
		description string
		before      uint32        // drops before the event
		event       time.Duration // after the step
		state       func(p protocol, index int, since time.Duration) (bufferState, bool)
		idle        bool // no Ping active from the step on
		// slack is how late it may be.
		slack    time.Duration
		expected result
	}{
		{"positive: 30 % full, 1 s into the try", 0, time.Second, constant(300, 0), false, 10 * ms, result{2, 0}},
		{"positive: 5 drops between two looks, and empty again", 0, time.Second, constant(0, 5), false, 10 * ms, result{2, 0}},
		{"positive: only the IPv6 socket fills", 0, time.Second, func(p protocol, _ int, _ time.Duration) (bufferState, bool) {
			if p == proto4 {
				return bufferState{0, size, 0}, true
			}
			return bufferState{500, size, 0}, true
		}, false, 10 * ms, result{2, 0}},
		{"negative: 5 % full", 0, time.Second, constant(50, 0), false, 0, result{1, never}},
		{"negative: drops from before the step", 7, time.Second, constant(0, 7), false, 0, result{1, never}},
		{"negative: the socket that is not in use fills with late replies", 0, time.Second, func(_ protocol, i int, _ time.Duration) (bufferState, bool) {
			return bufferState{uint32(i) * 900, size, uint32(i)}, true //nolint:gosec // 0 or 1
		}, false, 0, result{1, never}},
		{"boundary: exactly a quarter full", 0, time.Second, constant(250, 0), false, 0, result{1, never}},
		{"boundary: just above a quarter", 0, time.Second, constant(251, 0), false, 10 * ms, result{2, 0}},
		{"boundary: just before the end of the 10 s", 0, 9985 * ms, constant(300, 0), false, 10 * ms, result{2, 0}},
		{"boundary: 11 s after the step", 0, 11 * time.Second, constant(300, 0), false, governorTick, result{2, 0}},
		{"corner: the drops wrap at 32 bits", 1<<32 - 1, time.Second, constant(0, 1), false, 10 * ms, result{2, 0}},
		{"corner: more in the buffer than its size", 0, time.Second, constant(1200, 0), false, 10 * ms, result{2, 0}},
		{"corner: the buffers cannot be read any more", 0, time.Second, func(protocol, int, time.Duration) (bufferState, bool) { return bufferState{900, size, 9}, false }, false, 0, result{1, never}},
		{"corner: a size of 0", 0, time.Second, func(protocol, int, time.Duration) (bufferState, bool) { return bufferState{900, 0, 9}, true }, false, 0, result{1, never}},
		{"corner: no Ping active: a look a second", 0, 3500 * ms, constant(300, 0), true, governorIdle, result{2, 0}},
	}
	origListen, origConfigure := listenPacket, configure
	t.Cleanup(func() { listenPacket, configure = origListen, origConfigure })
	listenPacket = func(string, string) (*icmp.PacketConn, error) { return new(icmp.PacketConn), nil }
	configure = func(*icmp.PacketConn, protocol, int, int, bool) error { return nil }
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(2))
			synctest.Test(t, func(t *testing.T) {
				var event atomic.Pointer[time.Time]
				var looks atomic.Int64
				fakeBuffers(t, func(p protocol, i int) (bufferState, bool) {
					looks.Add(1)
					at := event.Load()
					if at == nil || time.Now().Before(*at) {
						return bufferState{0, size, tc.before}, true
					}
					return tc.state(p, i, time.Since(*at))
				})
				e, err := New(WithAutoSockets(2), WithReceivers(0, 1), WithKernelTimestamps(false))
				if err != nil {
					t.Fatalf("New: %v", err)
				}
				e.receivers[proto6] = 0 // the sockets are not real
				if err := e.Start(context.Background()); err != nil {
					t.Fatalf("Start: %v", err)
				}
				defer func() { _ = e.Close() }()
				s := e.shards[0]
				active := func(n int) {
					s.mu.Lock()
					defer s.mu.Unlock()
					clear(s.active)
					for i := range n {
						s.active[benchAddr(i)] = 1
					}
				}
				active(100)
				// play passes a time, in steps of 1 ms, with so many packets waiting, until
				// there are n sockets.
				play := func(d time.Duration, waiting, n int) bool {
					for end := time.Now().Add(d); time.Now().Before(end); {
						if e.Sockets() == n {
							return true
						}
						time.Sleep(ms)
						s.mu.Lock()
						if len(s.active) > 0 {
							s.packets += 100
							s.waits.at(time.Now()).send += time.Duration(waiting) * ms
						}
						s.mu.Unlock()
						synctest.Wait()
					}
					return e.Sockets() == n
				}
				play(300*ms, 0, 0)
				if n := looks.Load(); n > 2 { // a socket per family
					t.Errorf("%d looks in 300 ms with 1 socket that was never left, want one each %v", n, governorTick)
				}
				if !play(time.Second, 1000, 2) {
					t.Fatal("did not grow")
				}
				looks.Store(0)
				play(10*time.Second, 0, 0)
				if n := looks.Load(); n > 4*41 { // 4 sockets
					t.Errorf("%d looks in 10 s with the most sockets there were, want one each %v", n, governorTick)
				}
				if !play(31*time.Second, 0, 1) {
					t.Fatal("did not try 1 socket")
				}
				at := time.Now().Add(tc.event)
				event.Store(&at)
				if tc.idle {
					active(0)
				}
				play(tc.event, 0, 0)
				got := result{back: never}
				if play(20*time.Second, 0, 2) {
					got.back = max(time.Since(at)-tc.slack-ms, 0) // the steps are of 1 ms
				}
				got.sockets = e.Sockets()
				if got != tc.expected {
					t.Errorf("%+v, want %+v (%v after the event)", got, tc.expected, time.Since(at))
				}
			})
		})
	}
}

// TestWatchGrows checks when the governor goes to more than the sockets there ever were as
// a receive buffer fills, in synctest's time. The buffers are empty until the event.
func TestWatchGrows(t *testing.T) {
	const (
		ms    = time.Millisecond
		never = time.Duration(-1)
		large = 26_214_400
		small = 212_992
		mib   = 1 << 20
	)
	type states func(p protocol, i int, since time.Duration) (bufferState, bool)
	constant := func(used, size, drops uint32) states {
		return func(protocol, int, time.Duration) (bufferState, bool) { return bufferState{used, size, drops}, true }
	}
	// pulse fills a buffer to a half, and is read within 600 ms. It comes each 2 s. Half of
	// that time it is above a quarter, so that a look each 250 ms does not miss it.
	pulse := func(_ protocol, _ int, since time.Duration) (bufferState, bool) {
		if left := 600*ms - since%(2*time.Second); left > 0 {
			return bufferState{uint32(float64(large) / 2 * float64(left) / float64(600*ms)), large, 0}, true
		}
		return bufferState{0, large, 0}, true
	}
	// second fills only the socket that a growth has opened: by the standing queue before
	// the event, or as the first one was full, until 300 ms after it.
	second := func(first bool) states {
		return func(_ protocol, i int, since time.Duration) (bufferState, bool) {
			if first && since < 300*ms && i == 0 || (!first || since > 400*ms) && i == 1 {
				return bufferState{large / 2, large, 0}, true
			}
			return bufferState{0, large, 0}, true
		}
	}
	type result struct {
		sockets  int // at the end
		warnings int64
		grew     time.Duration // the first time, after the event; never: it did not
	}
	tests := []struct {
		description string
		sockets     int // before the event
		state       states
		fails       bool // opening a socket, from the event on
		took        time.Duration
		slack       time.Duration // how late it may grow
		expected    result
	}{
		{"positive: 2 of 4 sockets, 30 % full", 2, constant(large*3/10, large, 0), false, 900 * ms, watchTick, result{4, 0, 0}},
		{"positive: 1 socket that was never left", 1, constant(large*3/10, large, 0), false, 900 * ms, governorTick, result{2, 0, 0}},
		{"positive: a small buffer drops 5", 2, constant(0, small, 5), false, 900 * ms, watchTick, result{4, 0, 0}},
		{"positive: only the IPv6 buffer fills", 2, func(p protocol, _ int, _ time.Duration) (bufferState, bool) {
			if p == proto4 {
				return bufferState{0, large, 0}, true
			}
			return bufferState{large / 2, large, 0}, true
		}, false, 900 * ms, watchTick, result{4, 0, 0}},
		{"positive: only the socket opened for a standing queue fills", 2, second(false), false, 900 * ms, watchTick, result{4, 0, 0}},
		{"positive: only the socket opened for a full buffer fills", 1, second(true), false, 900 * ms, governorTick, result{4, 0, 0}},
		{"negative: a small buffer 90 % full, without a drop", 2, constant(small*9/10, small, 0), false, 5 * time.Second, 0, result{2, 0, never}},
		{"negative: 5 % full, more than 1 MiB", 2, constant(large/20, large, 0), false, 5 * time.Second, 0, result{2, 0, never}},
		{"boundary: exactly a quarter full", 2, constant(large/4, large, 0), false, 5 * time.Second, 0, result{2, 0, never}},
		{"boundary: just above a quarter", 2, constant(large/4+1, large, 0), false, 900 * ms, watchTick, result{4, 0, 0}},
		{"boundary: 1 byte less than 1 MiB", 2, constant(mib-1, 3*mib, 0), false, 5 * time.Second, 0, result{2, 0, never}},
		{"boundary: 1 MiB", 2, constant(mib, 3*mib, 0), false, 900 * ms, watchTick, result{4, 0, 0}},
		{"corner: one pulse, read within 600 ms: one step", 1, pulse, false, 1900 * ms, governorTick, result{2, 0, 0}},
		{"corner: the next pulse: another one", 1, pulse, false, 2100 * ms, governorTick, result{4, 0, 0}},
		{"corner: no socket can be opened: tried once a minute", 2, constant(large/2, large, 0), true, 150 * time.Second, 0, result{2, 3, never}},
		{"corner: the buffers cannot be read", 2, func(protocol, int, time.Duration) (bufferState, bool) { return bufferState{large, large, 9}, false }, false, 5 * time.Second, 0, result{2, 0, never}},
	}
	origListen, origConfigure := listenPacket, configure
	t.Cleanup(func() { listenPacket, configure = origListen, origConfigure })
	configure = func(*icmp.PacketConn, protocol, int, int, bool) error { return nil }
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(4))
			synctest.Test(t, func(t *testing.T) {
				var event atomic.Pointer[time.Time]
				listenPacket = func(string, string) (*icmp.PacketConn, error) {
					if tc.fails && event.Load() != nil {
						return nil, syscall.EMFILE
					}
					return new(icmp.PacketConn), nil
				}
				fakeBuffers(t, func(p protocol, i int) (bufferState, bool) {
					at := event.Load()
					if at == nil {
						return bufferState{0, large, 0}, true
					}
					return tc.state(p, i, time.Since(*at))
				})
				var warnings atomic.Int64
				e, err := New(WithAutoSockets(4), WithReceivers(0, 1), WithKernelTimestamps(false),
					WithLogger(slog.New(countingHandler{msg: "opening more sockets", n: &warnings})))
				if err != nil {
					t.Fatalf("New: %v", err)
				}
				e.receivers[proto6] = 0 // the sockets are not real
				e.policy.trial.wait = time.Hour
				if err := e.Start(context.Background()); err != nil {
					t.Fatalf("Start: %v", err)
				}
				defer func() { _ = e.Close() }()
				s := e.shards[0]
				s.mu.Lock()
				for i := range 100 {
					s.active[benchAddr(i)] = 1
				}
				s.mu.Unlock()
				for i := 0; e.Sockets() < tc.sockets; i++ {
					if i > 2000 {
						t.Fatal("did not grow")
					}
					time.Sleep(ms)
					s.mu.Lock()
					s.waits.at(time.Now()).send += 1000 * ms
					s.mu.Unlock()
					synctest.Wait()
				}
				time.Sleep(603 * ms) // settled, and not at the time of a look
				if n := e.Sockets(); n != tc.sockets {
					t.Fatalf("%d sockets before the event, want %d", n, tc.sockets)
				}
				at := time.Now()
				event.Store(&at)
				got := result{grew: never}
				for time.Since(at) < tc.took {
					time.Sleep(ms)
					synctest.Wait()
					if got.grew == never && e.Sockets() > tc.sockets {
						got.grew = max(time.Since(at)-tc.slack, 0)
					}
				}
				got.sockets, got.warnings = e.Sockets(), warnings.Load()
				if got != tc.expected {
					t.Errorf("%+v, want %+v", got, tc.expected)
				}
			})
		})
	}
}

// TestWatchRaces has the governor look at the buffers and go back while Pings move between
// the shards. It is meant for the race detector.
func TestWatchRaces(t *testing.T) {
	const ms = time.Millisecond
	tests := []struct {
		description string
		grow        bool          // there never were more sockets, so it grows
		bursts      bool          // the rate rises after it, then falls, which undoes it
		slow        bool          // because of slow sends, not of the buffers
		closeAt     time.Duration // 0: at the end
		expected    int           // times that it went to more sockets, at least
	}{
		{"positive: 200 Pings while it goes back", false, false, false, 0, 20},
		{"positive: 200 Pings while it grows", true, false, false, 0, 20},
		{"positive: 200 Pings in bursts: it grows, and the rate falls", true, true, false, 0, 20},
		{"positive: 200 Pings with slow sends in bursts", true, true, true, 0, 20},
		{"positive: slow sends while it goes back", false, false, true, 0, 20},
		{"corner: Close during slow sends", true, true, true, 55 * ms, 0},
		{"corner: Close while it goes back", false, false, false, 55 * ms, 0},
		{"corner: Close while it grows", true, false, false, 55 * ms, 0},
		{"corner: Close in the bursts", true, true, false, 55 * ms, 0},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				e := quietEngine(t, func(netip.Addr, int) (time.Duration, bool) { return ms, true }, WithSockets(4))
				e.policy = newPolicy(4)
				e.policy.grow(2, 1)
				e.policy.grow(4, 1)
				fakeBuffers(t, func(protocol, int) (bufferState, bool) { return bufferState{5e6, 1e7, 0}, true })
				gauges := make(bufferGauges, 0, 4)
				for i := range 4 {
					gauges = append(gauges, bufferGauge{index: i, read: newBufferReader(nil, proto4)})
				}
				var pings, governor sync.WaitGroup
				for i := range 200 {
					pings.Go(func() {
						r, err := e.Ping(context.Background(), benchAddr(i), 200, 0)
						if (err != nil) != (tc.closeAt > 0) || r.Failures > 0 {
							t.Errorf("target %d: %d failures, %v", i, r.Failures, err)
						}
					})
				}
				if tc.slow {
					for range 8 { // as many Pings do after their writes
						pings.Go(func() {
							for e.sleepCtx(ms/2) && e.pingsActive() {
								e.slow.tell()
							}
						})
					}
				}
				more := 0
				governor.Go(func() {
					for e.sleepCtx(ms) && e.pingsActive() {
						if tc.bursts && e.policy.sockets == 4 { // grown early, at no rate yet
							s := e.samplePressure(ms)
							e.policy.next(s)
							s.packets, s.interval = 1000, ms
							e.policy.next(s) // has the rate
							s.packets, s.interval = 0, shrinkAfter
							e.policy.next(s) // undoes it
							if e.policy.sockets != 2 {
								t.Errorf("%d sockets after a burst, want 2", e.policy.sockets)
							}
						} else {
							e.policy.undo()
						}
						if tc.grow {
							e.policy.most = e.policy.sockets
						}
						e.policy.looked(bufferLook{}, 200) // settled
						e.policy.sent(false, 200)
						have, ok := e.use(e.policy.sockets, 4, "test")
						if !ok || !e.sleepCtx(ms) {
							return
						}
						want := have
						if tc.slow {
							for range slowLooks {
								if !e.sleepCtx(ms) {
									return
								}
								want = e.policy.sent(e.slow.take(), e.activeAddrs())
							}
						} else {
							want = e.policy.looked(gauges.look(have), 200)
						}
						if want > have {
							if _, ok := e.use(want, have, "test"); !ok {
								return
							}
							more++
						}
					}
				})
				if tc.closeAt > 0 {
					time.Sleep(tc.closeAt)
					_ = e.Close()
				}
				pings.Wait()
				governor.Wait()
				if more < tc.expected {
					t.Errorf("went to more sockets %d times, want at least %d", more, tc.expected)
				}
				_ = e.Close()
			})
		})
	}
}

// pingsActive says whether any Ping is in flight.
func (e *Engine) pingsActive() bool { return e.activeAddrs() > 0 }

// TestCloseDuringWatch closes an engine that looks at its buffers every 10 ms.
func TestCloseDuringWatch(t *testing.T) {
	tests := []struct {
		description string
		after       time.Duration // into the watch
		expected    time.Duration // that Close takes
	}{
		{"corner: between two looks", 15 * time.Millisecond, 0},
		{"corner: at the time of a look", 20 * time.Millisecond, 0},
	}
	origListen, origConfigure := listenPacket, configure
	t.Cleanup(func() { listenPacket, configure = origListen, origConfigure })
	listenPacket = func(string, string) (*icmp.PacketConn, error) { return new(icmp.PacketConn), nil }
	configure = func(*icmp.PacketConn, protocol, int, int, bool) error { return nil }
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(2))
			synctest.Test(t, func(t *testing.T) { // which fails if a goroutine is left
				var looks atomic.Int64
				fakeBuffers(t, func(protocol, int) (bufferState, bool) { looks.Add(1); return bufferState{0, 1000, 0}, true })
				e, err := New(WithAutoSockets(2), WithReceivers(0, 1), WithKernelTimestamps(false), WithLogger(slog.New(slog.DiscardHandler)))
				if err != nil {
					t.Fatalf("New: %v", err)
				}
				e.policy.trial.wait = governorTick
				e.receivers[proto6] = 0 // the sockets are not real
				if err := e.Start(context.Background()); err != nil {
					t.Fatalf("Start: %v", err)
				}
				s := e.shards[0]
				s.mu.Lock()
				for i := range 100 {
					s.active[benchAddr(i)] = 1
				}
				s.mu.Unlock()
				for range 2 * governorTick / time.Millisecond { // two samples of pressure
					time.Sleep(time.Millisecond)
					s.mu.Lock()
					s.waits.at(time.Now()).send += time.Second
					s.mu.Unlock()
				}
				synctest.Wait()
				if n := e.Sockets(); n != 2 {
					t.Fatalf("%d sockets, want 2", n)
				}
				time.Sleep(2 * governorTick) // the first sample still has some of the pressure
				for e.Sockets() != 1 {
					time.Sleep(governorTick)
					synctest.Wait()
				}
				looks.Store(0)
				time.Sleep(tc.after)
				synctest.Wait()
				if looks.Load() == 0 {
					t.Error("no look before Close")
				}
				start := time.Now()
				if err := e.Close(); err != nil {
					t.Errorf("Close: %v", err)
				}
				if got := time.Since(start); got != tc.expected {
					t.Errorf("Close took %v, want %v", got, tc.expected)
				}
			})
		})
	}
}

// TestSocketBufferReader checks what the kernel says of real sockets, on loopback.
func TestSocketBufferReader(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux only")
	}
	const small = 4096 // the kernel makes it at least 2304, and doubles it
	type result struct{ known, used, dropped, full bool }
	tests := []struct {
		description string
		v6          bool
		buffer      int
		send        int
		read        bool // all replies, before the look
		closed      bool
		expected    result
	}{
		{"positive: 10 unread replies", false, 1 << 20, 10, false, false, result{known: true, used: true}},
		{"positive: more replies than the buffer holds", false, small, 200, false, false, result{true, true, true, true}},
		{"negative: nothing received", false, 1 << 20, 0, false, false, result{known: true}},
		{"boundary: all replies read, the drops stay", false, small, 200, true, false, result{known: true, dropped: true}},
		{"corner: IPv6", true, small, 200, false, false, result{true, true, true, true}},
		{"corner: a closed socket", false, small, 10, false, true, result{}},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			p, network, address, to := proto4, "udp4", "0.0.0.0", net.IPv4(127, 0, 0, 1)
			if tc.v6 {
				p, network, address, to = proto6, "udp6", "::", net.IPv6loopback
			}
			if !realICMP(network, address) {
				t.Skip("needs non-privileged ICMP sockets")
			}
			sock, err := icmp.ListenPacket(network, address)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = sock.Close() }()
			if tc.v6 {
				err = sock.IPv6PacketConn().PacketConn.(*net.UDPConn).SetReadBuffer(tc.buffer)
			} else {
				err = sock.IPv4PacketConn().PacketConn.(*net.UDPConn).SetReadBuffer(tc.buffer)
			}
			if err != nil {
				t.Fatal(err)
			}
			look := socketBufferReader(sock, p)
			packet := make([]byte, 64)
			packet[0] = 8
			if tc.v6 {
				packet[0] = 128
			}
			for i := range tc.send {
				packet[7] = byte(i)
				packet[2], packet[3] = 0, 0
				if !tc.v6 { // the kernel makes it for IPv6
					c := echoTestChecksum(packet)
					packet[2], packet[3] = byte(c>>8), byte(c) //nolint:gosec // the low byte
				}
				if _, err := sock.WriteTo(packet, &net.UDPAddr{IP: to}); err != nil {
					t.Fatal(err)
				}
			}
			time.Sleep(20 * time.Millisecond)
			if tc.read {
				_ = sock.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
				for buf := make([]byte, 1500); ; {
					if _, _, err := sock.ReadFrom(buf); err != nil {
						break
					}
				}
			}
			if tc.closed {
				_ = sock.Close()
			}
			s, ok := look()
			got := result{ok, s.used > 0, s.drops > 0, ok && s.used*4 > s.size*3}
			if got != tc.expected {
				t.Errorf("%+v from %+v, want %+v", got, s, tc.expected)
			}
			if ok && tc.buffer == 1<<20 && s.size < 1<<18 {
				t.Errorf("size %d, want about the %d that were asked for", s.size, tc.buffer)
			}
		})
	}
}

// echoTestChecksum is the Internet checksum of an even number of bytes.
func echoTestChecksum(b []byte) uint16 {
	var sum uint32
	for ; len(b) >= 2; b = b[2:] {
		sum += uint32(b[0])<<8 | uint32(b[1])
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum) //nolint:gosec // folded
}

func BenchmarkBufferLook(b *testing.B) {
	if !realICMP("udp4", "0.0.0.0") {
		b.Skip("needs non-privileged ICMP sockets")
	}
	sock, err := icmp.ListenPacket("udp4", "0.0.0.0")
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = sock.Close() }()
	g := bufferGauges{{sock: sock, read: socketBufferReader(sock, proto4)}}
	b.ReportAllocs()
	for b.Loop() {
		g.look(1)
	}
}

// TestWatchLooks counts how often the governor looks at a buffer, in synctest's time. The
// engine first grows to the sockets that a row says, and if tries is set tries half of them
// half a second later.
func TestWatchLooks(t *testing.T) {
	const ms = time.Millisecond
	tests := []struct {
		description string
		limit       int
		unknown     bool // the buffers cannot be read
		grown       int  // sockets
		tries       bool
		idle        bool
		from        time.Duration // after it has grown; looks are counted for a second
		// between fills the buffers a tenth, only between the samples.
		between  bool
		expected [3]int // the least and the most looks, and the sockets at the end
	}{
		{"positive: the first 10 s of a try: every 10 ms", 2, false, 2, true, false, time.Second, false, [3]int{95, 105, 1}},
		{"positive: 2 of 4 sockets: every 10 ms", 4, false, 2, false, false, time.Second, false, [3]int{95, 105, 2}},
		{"negative: never more than 1 socket: with each sample", 4, false, 1, false, false, time.Second, false, [3]int{4, 4, 1}},
		{"negative: the most sockets there may be: with each sample", 2, false, 2, false, false, time.Second, false, [3]int{4, 4, 2}},
		{"boundary: just before the 10 s are over", 2, false, 2, true, false, 9200 * ms, false, [3]int{95, 105, 1}},
		{"boundary: after them, back at 1 socket: with each sample", 2, false, 2, true, false, 10500 * ms, false, [3]int{4, 4, 1}},
		{"corner: no Ping active: once a second", 2, false, 2, true, true, 3500 * ms, false, [3]int{1, 1, 1}},
		{"corner: 2 of 4 sockets, no Ping active: once a second", 4, false, 2, false, true, 3500 * ms, false, [3]int{1, 1, 2}},
		{"corner: 2 of 4 sockets, but they cannot be read: with each sample", 4, true, 2, false, false, time.Second, false, [3]int{4, 4, 2}},
		{"corner: a buffer that is fuller only between the samples prevents a try", 4, false, 4, true, false, 4 * time.Second, true, [3]int{95, 105, 2}},
	}
	origListen, origConfigure := listenPacket, configure
	t.Cleanup(func() { listenPacket, configure = origListen, origConfigure })
	listenPacket = func(string, string) (*icmp.PacketConn, error) { return new(icmp.PacketConn), nil }
	configure = func(*icmp.PacketConn, protocol, int, int, bool) error { return nil }
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(tc.limit))
			synctest.Test(t, func(t *testing.T) {
				start := time.Now() // the samples are at multiples of governorTick from here
				var looks atomic.Int64
				fakeBuffers(t, func(_ protocol, i int) (bufferState, bool) {
					if i == 0 {
						looks.Add(1)
					}
					if tc.unknown {
						return bufferState{}, false
					}
					if since := time.Since(start) % governorTick; tc.between && since > 50*ms && since < 200*ms {
						return bufferState{100, 1000, 0}, true
					}
					return bufferState{0, 1000, 0}, true
				})
				e, err := New(WithAutoSockets(4), WithReceivers(0, 1), WithIPv6(false), WithKernelTimestamps(false))
				if err != nil {
					t.Fatalf("New: %v", err)
				}
				if tc.tries {
					e.policy.trial.wait = 2 * governorTick
				}
				if err := e.Start(context.Background()); err != nil {
					t.Fatalf("Start: %v", err)
				}
				defer func() { _ = e.Close() }()
				s := e.shards[0]
				setActive := func(n int) {
					s.mu.Lock()
					defer s.mu.Unlock()
					clear(s.active)
					for i := range n {
						s.active[benchAddr(i)] = 1
					}
				}
				setActive(100)
				for i := 0; tc.grown > 1 && e.Sockets() < tc.grown; i++ {
					if i > 2000 {
						t.Fatal("did not grow")
					}
					time.Sleep(ms)
					s.mu.Lock()
					s.waits.at(time.Now()).send += 1000 * ms
					s.mu.Unlock()
					synctest.Wait()
				}
				time.Sleep(700 * ms)
				if tc.idle {
					setActive(0)
				}
				time.Sleep(tc.from - 700*ms + ms/2)
				looks.Store(0)
				time.Sleep(time.Second)
				n := int(looks.Load())
				if n < tc.expected[0] || n > tc.expected[1] {
					t.Errorf("%d looks in a second, want %d to %d", n, tc.expected[0], tc.expected[1])
				}
				if got := e.Sockets(); got != tc.expected[2] {
					t.Errorf("%d sockets, want %d", got, tc.expected[2])
				}
			})
		})
	}
}

// TestBufferLook checks what is made of the states of several sockets.
func TestBufferLook(t *testing.T) {
	type result = bufferLook
	type states []bufferState // one per socket
	tests := []struct {
		description string
		inUse       int
		looks       []states
		expected    result // of the last look
	}{
		{"positive: the fullest counts", 2, []states{{{10, 100, 0}, {30, 100, 0}}}, result{0.3, 30, 0, true}},
		{"positive: drops of both add up", 2, []states{{{0, 100, 1}, {0, 100, 2}}, {{0, 100, 3}, {5, 100, 5}}}, result{1, 5, 5, true}},
		{"negative: drops from before the first look", 1, []states{{{10, 100, 9}}}, result{0.1, 10, 0, true}},
		{"negative: drops are counted once", 1, []states{{{0, 100, 0}}, {{0, 100, 4}}, {{0, 100, 4}}}, result{0, 0, 0, true}},
		{"negative: a socket not in use", 1, []states{{{10, 100, 0}, {0, 100, 0}}, {{10, 100, 0}, {99, 100, 4}}}, result{0.1, 10, 0, true}},
		{"boundary: no sockets", 1, []states{{}}, result{}},
		{"boundary: exactly full", 1, []states{{{100, 100, 0}}}, result{1, 100, 0, true}},
		{"corner: more than its size", 1, []states{{{140, 100, 0}}}, result{1, 140, 0, true}},
		{"corner: the drops wrap", 1, []states{{{0, 100, 1<<32 - 2}}, {{0, 100, 3}}}, result{1, 0, 5, true}},
		{"corner: one that cannot be read", 2, []states{{{0, 0, 0}, {20, 100, 0}}}, result{0.2, 20, 0, true}},
		{"corner: none can be read", 2, []states{{{0, 0, 0}, {0, 0, 0}}}, result{}},
		{"corner: a small buffer is the fuller one, a large one has more in it", 2, []states{{{90, 100, 0}, {500, 1000, 0}}}, result{0.9, 500, 0, true}},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			var now states
			var g bufferGauges
			for i := range tc.looks[0] {
				g = append(g, bufferGauge{index: i, read: func() (bufferState, bool) { return now[i], now[i].size > 0 }})
			}
			var got result
			for _, now = range tc.looks {
				got = g.look(tc.inUse)
			}
			if got != tc.expected {
				t.Errorf("%+v, want %+v", got, tc.expected)
			}
		})
	}
}

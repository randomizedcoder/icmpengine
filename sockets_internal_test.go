package icmpengine

import (
	"context"
	"net/netip"
	"runtime"
	"slices"
	"testing"
	"time"
)

// TestWithSockets checks the range New accepts, and that every socket's
// receivers get a histogram of their own.
func TestWithSockets(t *testing.T) {
	tests := []struct {
		description string
		opts        []Option
		expected    int // sockets per family; 0 for an error
	}{
		{"positive: 4", []Option{WithSockets(4)}, 4},
		{"boundary: 1", []Option{WithSockets(1)}, 1},
		{"boundary: 64", []Option{WithSockets(64)}, 64},
		{"boundary: 65", []Option{WithSockets(65)}, 0},
		{"negative: 0", []Option{WithSockets(0)}, 0},
		{"negative: -1", []Option{WithSockets(-1)}, 0},
		{"corner: not given", nil, 1},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			e, err := New(append([]Option{WithReceivers(3, 2)}, tc.opts...)...)
			if tc.expected == 0 {
				if err == nil {
					t.Error("err = nil, want an error")
				}
				return
			}
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			if e.nSockets != tc.expected {
				t.Errorf("sockets = %d, want %d", e.nSockets, tc.expected)
			}
			for _, hs := range [][2][]readDelayHist{e.readDelays, e.writeDelays} {
				if len(hs[0]) != 3*tc.expected || len(hs[1]) != 2*tc.expected {
					t.Errorf("histograms = %d and %d, want %d and %d", len(hs[0]), len(hs[1]), 3*tc.expected, 2*tc.expected)
				}
			}
		})
	}
}

// TestSocketIndex checks that targets spread evenly over the sockets, in range.
func TestSocketIndex(t *testing.T) {
	consecutive := func(from string, step int) []netip.Addr {
		addrs := make([]netip.Addr, 0, 1000)
		for a := netip.MustParseAddr(from); len(addrs) < cap(addrs); {
			addrs = append(addrs, a)
			for range step {
				a = a.Next()
			}
		}
		return addrs
	}
	each := func(at func(i int) netip.Addr) []netip.Addr {
		addrs := make([]netip.Addr, 1000)
		for i := range addrs {
			addrs[i] = at(i)
		}
		return addrs
	}
	v6net := func(i int) netip.Addr { // host ::1 of the ith /64
		return netip.AddrFrom16([16]byte{0xfd, 0x20, 6: byte(i >> 8), 7: byte(i), 15: 1})
	}
	type bounds struct{ low, high int } // targets per socket
	tests := []struct {
		description string
		addrs       []netip.Addr
		n           int
		expected    bounds
	}{
		{"positive: 1,000 consecutive IPv4 addresses over 4", consecutive("10.20.0.0", 1), 4, bounds{200, 300}},
		{"positive: 1,000 consecutive IPv6 addresses over 4", consecutive("fd20:20::", 1), 4, bounds{200, 300}},
		{"positive: one IPv4 address in each of 1,000 /24s over 8", consecutive("10.20.0.1", 256), 8, bounds{80, 170}},
		{"positive: one IPv4 address in each of 1,000 /16s over 8", each(func(i int) netip.Addr { return netip.AddrFrom4([4]byte{byte(10 + i>>8), byte(i), 0, 1}) }), 8, bounds{80, 170}},
		{"positive: one IPv6 address in each of 1,000 /64s over 8", each(v6net), 8, bounds{80, 170}},
		{"positive: 1,000 random-looking IPv6 hosts over 8", each(func(i int) netip.Addr {
			h := uint64(i) * 0xd6e8feb86659fd93 //nolint:gosec // small
			return netip.AddrFrom16([16]byte{0xfd, 0x20, 8: byte(h >> 56), byte(h >> 48), byte(h >> 40), 0xff, 0xfe, byte(h >> 32), byte(h >> 24), byte(h >> 16)})
		}), 8, bounds{80, 170}},
		{"boundary: n = 1", consecutive("10.20.0.0", 1), 1, bounds{1000, 1000}},
		{"boundary: n = 64", consecutive("10.20.0.0", 1), 64, bounds{1, 40}},
		{"corner: the same address every time", slices.Repeat([]netip.Addr{netip.MustParseAddr("10.20.0.7")}, 1000), 4, bounds{0, 1000}},
		{"corner: an IPv4 address and its mapped IPv6 form", []netip.Addr{netip.MustParseAddr("10.20.0.7"), netip.MustParseAddr("::ffff:10.20.0.7")}, 64, bounds{0, 2}},
		{"corner: n = 3, not a power of two", consecutive("10.20.0.0", 1), 3, bounds{270, 400}},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			got := make([]int, tc.n)
			for _, a := range tc.addrs {
				got[socketIndex(a, tc.n)]++ // panics if out of range
			}
			for k, c := range got {
				if c < tc.expected.low || c > tc.expected.high {
					t.Errorf("socket %d has %d targets, want %d to %d", k, c, tc.expected.low, tc.expected.high)
				}
			}
			if tc.addrs[0].Unmap() == tc.addrs[1].Unmap() && slices.Max(got) != len(tc.addrs) {
				t.Errorf("one address went to several sockets: %v", got)
			}
			if a := testing.AllocsPerRun(100, func() { socketIndex(tc.addrs[0], tc.n) }); a != 0 {
				t.Errorf("%v allocations, want 0", a)
			}
		})
	}
}

// TestSocketsLoopback pings real loopback targets and checks that each
// target's replies came in on the socket it hashes to.
func TestSocketsLoopback(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("replies per socket are counted from kernel timestamps, linux only")
	}
	const (
		receivers = 2
		count     = 20
	)
	v4 := make([]netip.Addr, 0, 50)
	for i := range 50 {
		v4 = append(v4, netip.AddrFrom4([4]byte{127, 0, 2, byte(i + 1)}))
	}
	tests := []struct {
		description string
		sockets     int
		addrs       []netip.Addr
		expected    int // successes
	}{
		{"positive: 4 sockets, 50 IPv4 targets", 4, v4, 50 * count},
		{"positive: 2 sockets, one IPv6 target", 2, []netip.Addr{netip.MustParseAddr("::1")}, count},
		{"boundary: 1 socket, 50 IPv4 targets", 1, v4, 50 * count},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			e, proto := startSockets(t, tc.addrs[0], WithSockets(tc.sockets), WithReceivers(receivers, receivers))
			defer func() { _ = e.Close() }()
			targets := make([]Target, 0, len(tc.addrs))
			want := make([]uint64, tc.sockets) // replies per socket
			for _, a := range tc.addrs {
				targets = append(targets, Target{Addr: a, Count: count})
				want[socketIndex(a, tc.sockets)] += count
			}
			results, err := e.PingAll(context.Background(), len(targets), targets)
			if err != nil {
				t.Fatalf("PingAll: %v", err)
			}
			successes := 0
			for _, r := range results {
				successes += r.Successes
			}
			if successes != tc.expected {
				t.Errorf("successes = %d, want %d", successes, tc.expected)
			}
			hs := e.readDelays[0]
			if proto == proto6 {
				hs = e.readDelays[1]
			}
			got := make([]uint64, tc.sockets)
			for r := range hs {
				for i := range hs[r].counts {
					got[r/receivers] += hs[r].counts[i].Load()
				}
			}
			if !slices.Equal(got, want) {
				t.Errorf("replies per socket = %v, want %v", got, want)
			}
		})
	}
}

// TestSocketsClose checks that Close wakes the receivers of every socket: a
// receiver it missed would hold it up for the read deadline.
func TestSocketsClose(t *testing.T) {
	const readDeadline = 3 * time.Second
	tests := []struct {
		description string
		pinging     bool
		settle      time.Duration // from Start to Close
		repeats     int
		expected    time.Duration // Close returns within this
	}{
		{"corner: 4 sockets with 4 receivers each, idle", false, 50 * time.Millisecond, 1, readDeadline / 2},
		{"corner: 4 sockets with 4 receivers each, during Pings", true, 50 * time.Millisecond, 1, readDeadline / 2},
		{"corner: closed while the receivers are still starting", false, 0, 50, readDeadline / 2},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			for range tc.repeats {
				before := runtime.NumGoroutine()
				e, _ := startSockets(t, netip.MustParseAddr("127.0.0.1"),
					WithSockets(4), WithReceivers(4, 4), WithReadDeadline(readDeadline))
				pinged := make(chan struct{})
				go func() {
					defer close(pinged)
					if !tc.pinging {
						return
					}
					var targets []Target
					for i := range 50 {
						targets = append(targets, Target{Addr: netip.AddrFrom4([4]byte{127, 0, 3, byte(i + 1)}), Count: 10_000, Interval: time.Millisecond})
					}
					_, _ = e.PingAll(context.Background(), len(targets), targets) // cut short by Close
				}()
				time.Sleep(tc.settle) // the receivers park in their reads
				start := time.Now()
				if err := e.Close(); err != nil {
					t.Errorf("Close: %v", err)
				}
				if d := time.Since(start); d > tc.expected {
					t.Fatalf("Close took %v, want at most %v", d, tc.expected)
				}
				<-pinged
				for deadline := time.Now().Add(5 * time.Second); runtime.NumGoroutine() > before; time.Sleep(time.Millisecond) {
					if time.Now().After(deadline) {
						t.Fatalf("%d goroutines, %d before the engine", runtime.NumGoroutine(), before)
					}
				}
			}
		})
	}
}

// startSockets starts an engine with real sockets, or skips the test if addr's
// family is unavailable here.
func startSockets(t *testing.T, addr netip.Addr, opts ...Option) (*Engine, protocol) {
	t.Helper()
	proto, _ := protocolFor(addr)
	network, address := networkForProtocol(proto)
	if !realICMP(network, address) {
		t.Skip("non-privileged ICMP socket unavailable for this family")
	}
	e, err := New(opts...)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := e.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	return e, proto
}

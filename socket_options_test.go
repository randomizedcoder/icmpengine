package icmpengine_test

import (
	"context"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/randomizedcoder/icmpengine"
)

// skipUnlessNonPrivICMP skips the test unless a non-privileged ICMP engine can
// be started here (permissive net.ipv4.ping_group_range and IPv4+IPv6 loopback).
func skipUnlessNonPrivICMP(t *testing.T) {
	t.Helper()
	eng, err := icmpengine.New(icmpengine.WithLogger(nil))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := eng.Start(context.Background()); err != nil {
		t.Skipf("non-privileged ICMP unavailable: %v", err)
	}
	_ = eng.Close()
}

// startRealEngine builds and starts an engine on real sockets, registering
// cleanup. It fails the test (rather than skipping) on Start errors, so call
// skipUnlessNonPrivICMP first where the environment may lack permissions.
func startRealEngine(t *testing.T, opts ...icmpengine.Option) (*icmpengine.Engine, context.Context) {
	t.Helper()
	base := []icmpengine.Option{
		icmpengine.WithLogger(nil),
		icmpengine.WithTimeout(time.Second),
		icmpengine.WithReadDeadline(time.Second),
	}
	eng, err := icmpengine.New(append(base, opts...)...)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	t.Cleanup(func() { _ = eng.Close() })
	if err := eng.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	return eng, ctx
}

// TestWithSourceLoopback binds to 127.0.0.1 and pings it.
func TestWithSourceLoopback(t *testing.T) {
	skipUnlessNonPrivICMP(t)
	eng, ctx := startRealEngine(t, icmpengine.WithSource(netip.MustParseAddr("127.0.0.1")))
	res, err := eng.Ping(ctx, netip.MustParseAddr("127.0.0.1"), 1, 0)
	if err != nil {
		t.Fatalf("Ping: %v", err)
	}
	if res.Successes != 1 {
		t.Fatalf("successes = %d, want 1", res.Successes)
	}
}

// TestWithSourceInvalid confirms binding to a non-local source fails at Start.
func TestWithSourceInvalid(t *testing.T) {
	skipUnlessNonPrivICMP(t)
	// 192.0.2.1 (TEST-NET-1, RFC 5737) is not a local address, so bind must fail.
	eng, err := icmpengine.New(icmpengine.WithLogger(nil), icmpengine.WithSource(netip.MustParseAddr("192.0.2.1")))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = eng.Close() }()
	if err := eng.Start(context.Background()); err == nil {
		t.Fatal("Start with non-local source: want error, got nil")
	}
}

// TestWithDontFragmentLoopback confirms an engine with DF set starts and pings
// loopback (a small packet is well under the loopback MTU, so DF does not drop it).
func TestWithDontFragmentLoopback(t *testing.T) {
	skipUnlessNonPrivICMP(t)
	eng, ctx := startRealEngine(t, icmpengine.WithDontFragment(true))
	res, err := eng.Ping(ctx, netip.MustParseAddr("127.0.0.1"), 1, 0, icmpengine.PayloadSize(56))
	if err != nil {
		t.Fatalf("Ping: %v", err)
	}
	if res.Successes != 1 {
		t.Fatalf("successes = %d, want 1", res.Successes)
	}
}

// TestHopLimitLoopback checks that reply TTLs / hop limits are reported. A
// loopback reply is sent by the local kernel with its default TTL / hop limit.
func TestHopLimitLoopback(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("reply hop limits are reported on linux only")
	}
	skipUnlessNonPrivICMP(t)
	eng, ctx := startRealEngine(t)
	tests := []struct {
		description string
		addr        string
		sysctl      string // file holding the kernel's default TTL / hop limit (the expected value)
	}{
		{"positive: IPv4 loopback reply TTL", "127.0.0.1", "/proc/sys/net/ipv4/ip_default_ttl"},
		{"positive: IPv6 loopback reply hop limit", "::1", "/proc/sys/net/ipv6/conf/lo/hop_limit"},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			raw, err := os.ReadFile(tc.sysctl)
			if err != nil {
				t.Skipf("reading %s: %v", tc.sysctl, err)
			}
			expected, err := strconv.Atoi(strings.TrimSpace(string(raw)))
			if err != nil {
				t.Fatalf("parsing %s: %v", tc.sysctl, err)
			}
			res, err := eng.Ping(ctx, netip.MustParseAddr(tc.addr), 2, 0)
			if err != nil {
				t.Fatalf("Ping: %v", err)
			}
			if len(res.HopLimits) != res.Successes || res.Successes == 0 {
				t.Fatalf("HopLimits = %v, Successes = %d", res.HopLimits, res.Successes)
			}
			for _, h := range res.HopLimits {
				if h != expected {
					t.Errorf("hop limit = %d, want %d", h, expected)
				}
			}
		})
	}
}

// TestKernelTimestampsLoopback checks that loopback replies carry the kernel's
// receive time when kernel timestamps are on, and that they are timed when
// read when they are off: ReadDelays counts only stamped replies.
func TestKernelTimestampsLoopback(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("kernel receive timestamps are read on linux only")
	}
	skipUnlessNonPrivICMP(t)
	tests := []struct {
		description string
		on          bool
		addr        string
		expected    uint64 // replies counted in ReadDelays
	}{
		{"positive: stamps on, 10 IPv4 pings", true, "127.0.0.1", 10},
		{"positive: stamps on, 10 IPv6 pings", true, "::1", 10},
		{"negative: stamps off, 10 IPv4 pings", false, "127.0.0.1", 0},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			eng, ctx := startRealEngine(t, icmpengine.WithKernelTimestamps(tc.on))
			res, err := eng.Ping(ctx, netip.MustParseAddr(tc.addr), 10, time.Millisecond)
			if err != nil {
				t.Fatalf("Ping: %v", err)
			}
			if res.Successes != 10 {
				t.Fatalf("successes = %d, want 10", res.Successes)
			}
			if got := eng.ReadDelays().Total(); got != tc.expected {
				t.Errorf("ReadDelays().Total() = %d, want %d", got, tc.expected)
			}
			for _, rtt := range res.RTTs {
				if rtt <= 0 || rtt > time.Second {
					t.Errorf("RTT %v outside (0, 1s]", rtt)
				}
			}
		})
	}
}

// TestReceiveBatchLoopback pings many loopback addresses at once, so that
// replies queue up and receivers read several per call, at each batch size.
func TestReceiveBatchLoopback(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("receive batching is linux only")
	}
	skipUnlessNonPrivICMP(t)
	const (
		addrs = 50
		count = 20
	)
	tests := []struct {
		description string
		batch       int
		expected    int // successes
	}{
		{"positive: batch 32 (the default)", 32, addrs * count},
		{"boundary: batch 1 reads one at a time", 1, addrs * count},
		{"boundary: batch 1024, the largest", 1024, addrs * count},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			eng, ctx := startRealEngine(t, icmpengine.WithReceiveBatch(tc.batch))
			targets := make([]icmpengine.Target, 0, addrs)
			for i := range addrs {
				targets = append(targets, icmpengine.Target{Addr: netip.AddrFrom4([4]byte{127, 0, 1, byte(i + 1)}), Count: count})
			}
			results, err := eng.PingAll(ctx, addrs, targets)
			if err != nil {
				t.Fatalf("PingAll: %v", err)
			}
			got := 0
			for _, r := range results {
				got += r.Successes
			}
			if got != tc.expected {
				t.Errorf("successes = %d, want %d", got, tc.expected)
			}
			if d := eng.ReadDelays().Total(); d != uint64(tc.expected) {
				t.Errorf("read delays = %d, want %d", d, tc.expected)
			}
			// On loopback the kernel makes the reply inside the sendto, so
			// it arrives before the write returns and is timed from the
			// registration: few or no write delays are counted.
			if d := eng.WriteDelays().Total(); d > uint64(tc.expected) {
				t.Errorf("write delays = %d, want at most %d", d, tc.expected)
			}
		})
	}
}

// TestWithReceiveBatch checks the range New accepts.
func TestWithReceiveBatch(t *testing.T) {
	tests := []struct {
		description string
		n           int
		expected    bool // New succeeds
	}{
		{"positive: 32", 32, true},
		{"boundary: 1", 1, true},
		{"boundary: 1024", 1024, true},
		{"negative: 0", 0, false},
		{"negative: 1025", 1025, false},
		{"corner: negative", -1, false},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			_, err := icmpengine.New(icmpengine.WithReceiveBatch(tc.n))
			if (err == nil) != tc.expected {
				t.Errorf("New(WithReceiveBatch(%d)) error = %v, want success %t", tc.n, err, tc.expected)
			}
		})
	}
}

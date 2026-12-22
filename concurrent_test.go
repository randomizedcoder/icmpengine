package icmpengine_test

import (
	"net/netip"
	"sync"
	"testing"

	"github.com/randomizedcoder/icmpengine"
)

// TestConcurrentPingsLoopback runs several Pings to one loopback address at
// once on real sockets: each gets all of its replies.
func TestConcurrentPingsLoopback(t *testing.T) {
	skipUnlessNonPrivICMP(t)
	eng, ctx := startRealEngine(t)
	tests := []struct {
		description string
		addr        string
		pings       int
		count       int
		payload     int
		expected    int // successes per Ping
	}{
		{"boundary: one ping", "127.0.0.1", 1, 3, 0, 3},
		{"positive: two pings", "127.0.0.1", 2, 3, 0, 3},
		{"positive: many pings", "127.0.0.1", 200, 3, 0, 3},
		{"positive: many pings, ipv6", "::1", 200, 3, 0, 3},
		{"positive: with a payload", "127.0.0.1", 50, 2, 56, 2},
		{"boundary: one packet each", "127.0.0.1", 200, 1, 0, 1},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			addr := netip.MustParseAddr(tc.addr)
			var wg sync.WaitGroup
			for range tc.pings {
				wg.Go(func() {
					r, err := eng.Ping(ctx, addr, tc.count, 0, icmpengine.PayloadSize(tc.payload))
					if err != nil {
						t.Errorf("Ping: %v", err)
					}
					if r.Successes != tc.expected || r.Failures != 0 {
						t.Errorf("successes=%d failures=%d, want %d/0", r.Successes, r.Failures, tc.expected)
					}
				})
			}
			wg.Wait()
		})
	}
}

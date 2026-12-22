package icmpengine_test

import (
	"net/netip"
	"testing"

	"github.com/randomizedcoder/icmpengine"
)

// TestPayloadSizesLoopback pings loopback on real sockets with payloads around
// the sizes the reply check treats differently: no nonce below 8 bytes, and a
// reply cut to the read buffer above 192. Every reply must be accepted.
func TestPayloadSizesLoopback(t *testing.T) {
	skipUnlessNonPrivICMP(t)
	eng, ctx := startRealEngine(t)
	tests := []struct {
		description string
		addr        string
		payload     int
		expected    int
	}{
		{"boundary: no payload", "127.0.0.1", 0, 3},
		{"boundary: 1 byte", "127.0.0.1", 1, 3},
		{"boundary: 7 bytes, no nonce", "127.0.0.1", 7, 3},
		{"boundary: 8 bytes, all nonce", "127.0.0.1", 8, 3},
		{"boundary: 9 bytes", "127.0.0.1", 9, 3},
		{"positive: 56 bytes", "127.0.0.1", 56, 3},
		{"boundary: 192 bytes, the reply fills the read buffer", "127.0.0.1", 192, 3},
		{"boundary: 193 bytes, the reply is cut", "127.0.0.1", 193, 3},
		{"positive: 1400 bytes", "127.0.0.1", 1400, 3},
		{"positive: 9000 bytes", "127.0.0.1", 9000, 3},
		{"boundary: ipv6, no payload", "::1", 0, 3},
		{"boundary: ipv6, 7 bytes", "::1", 7, 3},
		{"boundary: ipv6, 8 bytes", "::1", 8, 3},
		{"positive: ipv6, 56 bytes", "::1", 56, 3},
		{"boundary: ipv6, 192 bytes", "::1", 192, 3},
		{"boundary: ipv6, 193 bytes", "::1", 193, 3},
		{"positive: ipv6, 1400 bytes", "::1", 1400, 3},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			r, err := eng.Ping(ctx, netip.MustParseAddr(tc.addr), tc.expected, 0, icmpengine.PayloadSize(tc.payload))
			if err != nil {
				t.Fatalf("Ping: %v", err)
			}
			if r.Successes != tc.expected || r.Failures != 0 {
				t.Errorf("successes=%d failures=%d, want %d/0", r.Successes, r.Failures, tc.expected)
			}
		})
	}
	if n := eng.RejectedReplies(); n != 0 {
		t.Errorf("%d replies rejected, want 0", n)
	}
}

package icmpengine

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"
)

// echoReply builds an n-byte ICMP echo reply datagram carrying seq (n >= 8 for
// a parseable reply; shorter values exercise truncation).
func echoReply(seq sequence, n int) []byte {
	b := make([]byte, max(n, 8))
	binary.BigEndian.PutUint16(b[6:8], uint16(seq))
	return b[:n]
}

// injectReply feeds a datagram into the engine as if a receiver read it.
func injectReply(e *Engine, from netip.Addr, seq sequence, n int) {
	e.handleReply(e.shards[0], echoReply(seq, n), -1, &net.UDPAddr{IP: net.IP(from.AsSlice())}, time.Now(), proto4, 0)
}

// TestStaleReplyMatching checks that a reply to an earlier, timed-out Ping is
// never counted as a reply to a later Ping to the same address. It runs Ping A
// (count 1, times out), then Ping B, and injects datagrams while B is waiting.
func TestStaleReplyMatching(t *testing.T) {
	target := netip.MustParseAddr("192.0.2.1")
	other := netip.MustParseAddr("192.0.2.2")
	const timeout = time.Second

	type outcome struct{ successes, failures int }
	tests := []struct {
		description string
		skipB       bool          // inject after A with no Ping in flight
		bCount      int           // packets in Ping B
		delay       time.Duration // wait before injecting (lets B reach a later packet)
		inject      func(e *Engine, aSeq, bSeq sequence)
		expected    outcome
	}{
		{
			description: "positive: fresh reply to the current ping matches",
			bCount:      1,
			inject:      func(e *Engine, _, b sequence) { injectReply(e, target, b, 8) },
			expected:    outcome{successes: 1},
		},
		{
			description: "negative: stale reply from the timed-out ping is ignored (reported bug)",
			bCount:      1,
			inject:      func(e *Engine, a, _ sequence) { injectReply(e, target, a, 8) },
			expected:    outcome{failures: 1},
		},
		{
			description: "negative: reply from a different address is ignored",
			bCount:      1,
			inject:      func(e *Engine, _, b sequence) { injectReply(e, other, b, 8) },
			expected:    outcome{failures: 1},
		},
		{
			description: "negative: duplicate reply is counted once",
			bCount:      1,
			inject: func(e *Engine, _, b sequence) {
				injectReply(e, target, b, 8)
				injectReply(e, target, b, 8)
			},
			expected: outcome{successes: 1},
		},
		{
			description: "negative: truncated datagram is ignored",
			bCount:      1,
			inject:      func(e *Engine, _, b sequence) { injectReply(e, target, b, 7) },
			expected:    outcome{failures: 1},
		},
		{
			description: "boundary: stale reply with no ping in flight is dropped",
			skipB:       true,
			inject:      func(e *Engine, a, _ sequence) { injectReply(e, target, a, 8) },
		},
		{
			description: "corner: stale reply mid-sequence of a 5-packet ping",
			bCount:      5,
			delay:       2*timeout + timeout/2, // B is waiting on its third packet
			inject:      func(e *Engine, a, _ sequence) { injectReply(e, target, a, 8) },
			expected:    outcome{failures: 5},
		},
	}

	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				e, err := New(WithFakeSuccess(true), WithTimeout(timeout))
				if err != nil {
					t.Fatalf("New: %v", err)
				}
				// Never respond: every packet times out unless a reply is injected.
				e.responder = func(netip.Addr, int) (time.Duration, bool) { return 0, false }
				ctx := context.Background()
				if err := e.Start(ctx); err != nil {
					t.Fatalf("Start: %v", err)
				}
				defer func() { _ = e.Close() }()

				aSeq := sequence(e.seqNext.Load())
				ra, err := e.Ping(ctx, target, 1, 0, PayloadSize(0))
				if err != nil || ra.Failures != 1 {
					t.Fatalf("Ping A: failures=%d err=%v, want 1/nil", ra.Failures, err)
				}

				if tc.skipB {
					tc.inject(e, aSeq, 0) // must not panic or block
					return
				}

				bSeq := sequence(e.seqNext.Load())
				done := make(chan Result, 1)
				go func() {
					r, err := e.Ping(ctx, target, tc.bCount, 0, PayloadSize(0))
					if err != nil {
						t.Errorf("Ping B: %v", err)
					}
					done <- r
				}()
				if tc.delay > 0 {
					time.Sleep(tc.delay)
				}
				synctest.Wait() // B is parked waiting on its current packet
				tc.inject(e, aSeq, bSeq)
				rb := <-done

				got := outcome{successes: rb.Successes, failures: rb.Failures}
				if got != tc.expected {
					t.Errorf("Ping B = %+v, want %+v", got, tc.expected)
				}
				if len(rb.RTTs) != rb.Successes {
					t.Errorf("len(RTTs) = %d, want Successes %d", len(rb.RTTs), rb.Successes)
				}
			})
		})
	}
}

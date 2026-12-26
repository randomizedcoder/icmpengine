package icmpengine

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"
)

// TestLateReply checks that a reply read after its request's timeout is a
// loss even when the expirer has not yet reported the timeout: under load the
// expirer runs late, and the reply must not then count as a success with an
// RTT past the timeout. Each row injects one reply, read at expiry+offset,
// while the expirer is still asleep. With a kernel receive time, the arrival
// decides instead: a reply that arrived in time is a success however late it
// is read.
func TestLateReply(t *testing.T) {
	target := netip.MustParseAddr("192.0.2.1")
	const timeout = time.Second

	type outcome struct {
		successes, failures int
		late, rejected      uint64
		readDelays          uint64 // replies counted in ReadDelays
		writeDelays         uint64 // replies counted in WriteDelays
	}
	tests := []struct {
		description string
		offset      time.Duration // receive time relative to the request's expiry
		n           int           // reply length; the request is 8 bytes
		stamped     bool          // the reply has a kernel receive time...
		arrived     time.Duration // ...this long after the request's expiry
		wrote       time.Duration // the write returned this long after registration; 0 for not stored
		rtt         time.Duration // the success's RTT, if not 0
		expected    outcome
	}{
		{
			description: "positive: reply half way to the timeout is a success",
			offset:      -timeout / 2,
			n:           8,
			expected:    outcome{successes: 1},
		},
		{
			description: "boundary: reply read exactly at the expiry is a success",
			offset:      0,
			n:           8,
			expected:    outcome{successes: 1},
		},
		{
			description: "boundary: reply 1 ns after the expiry is a late timeout",
			offset:      time.Nanosecond,
			n:           8,
			expected:    outcome{failures: 1, late: 1},
		},
		{
			description: "negative: reply 250 ms late, as seen under load, is a late timeout",
			offset:      250 * time.Millisecond,
			n:           8,
			expected:    outcome{failures: 1, late: 1},
		},
		{
			description: "corner: a late reply that does not match is rejected, not late",
			offset:      time.Millisecond,
			n:           9,
			expected:    outcome{failures: 1, rejected: 1},
		},
		{
			description: "positive: arrived before expiry, read 250 ms after, is a success",
			offset:      250 * time.Millisecond,
			n:           8,
			stamped:     true,
			arrived:     -time.Millisecond,
			expected:    outcome{successes: 1, readDelays: 1},
		},
		{
			description: "boundary: arrived exactly at expiry, read later, is a success",
			offset:      time.Millisecond,
			n:           8,
			stamped:     true,
			arrived:     0,
			expected:    outcome{successes: 1, readDelays: 1},
		},
		{
			description: "negative: arrived 1 ns after expiry is a late timeout",
			offset:      time.Millisecond,
			n:           8,
			stamped:     true,
			arrived:     time.Nanosecond,
			expected:    outcome{failures: 1, late: 1, readDelays: 1},
		},
		{
			description: "corner: kernel time after the read (clock stepped) falls back to the read time",
			offset:      time.Millisecond,
			n:           8,
			stamped:     true,
			arrived:     2 * time.Millisecond,
			expected:    outcome{failures: 1, late: 1},
		},
		{
			description: "positive: written 200 ms after registration, the RTT counts from the write",
			offset:      time.Millisecond,
			n:           8,
			stamped:     true,
			arrived:     -time.Millisecond,
			wrote:       200 * time.Millisecond,
			rtt:         799 * time.Millisecond,
			expected:    outcome{successes: 1, readDelays: 1, writeDelays: 1},
		},
		{
			description: "boundary: written at the arrival, the RTT is 0",
			offset:      time.Millisecond,
			n:           8,
			stamped:     true,
			arrived:     -time.Millisecond,
			wrote:       timeout - time.Millisecond,
			rtt:         0,
			expected:    outcome{successes: 1, readDelays: 1, writeDelays: 1},
		},
		{
			description: "negative: write time not stored yet, the RTT counts from registration",
			offset:      time.Millisecond,
			n:           8,
			stamped:     true,
			arrived:     -time.Millisecond,
			rtt:         timeout - time.Millisecond,
			expected:    outcome{successes: 1, readDelays: 1},
		},
		{
			description: "corner: write time after the arrival (stored late), the RTT counts from registration",
			offset:      time.Millisecond,
			n:           8,
			stamped:     true,
			arrived:     -time.Millisecond,
			wrote:       timeout - time.Millisecond/2,
			rtt:         timeout - time.Millisecond,
			expected:    outcome{successes: 1, readDelays: 1},
		},
		{
			description: "corner: a late reply's write delay is not counted",
			offset:      time.Millisecond,
			n:           8,
			stamped:     true,
			arrived:     time.Nanosecond,
			wrote:       200 * time.Millisecond,
			expected:    outcome{failures: 1, late: 1, readDelays: 1},
		},
	}

	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				e, err := New(WithFakeSuccess(true), WithTimeout(timeout))
				if err != nil {
					t.Fatalf("New: %v", err)
				}
				// Never respond: the packet times out unless a reply is injected.
				e.responder = func(netip.Addr, int) (time.Duration, bool) { return 0, false }
				ctx := context.Background()
				if err := e.Start(ctx); err != nil {
					t.Fatalf("Start: %v", err)
				}
				defer func() { _ = e.Close() }()

				done := make(chan Result, 1)
				go func() {
					r, err := e.Ping(ctx, target, 1, 0, PayloadSize(0))
					if err != nil {
						t.Errorf("Ping: %v", err)
					}
					done <- r
				}()
				synctest.Wait() // the Ping waits, the expirer sleeps until the expiry

				e.shards[0].mu.Lock()
				p, ok := e.shards[0].queue.peek()
				e.shards[0].mu.Unlock()
				if !ok {
					t.Fatal("no outstanding request")
				}
				meta := rxMeta{hopLimit: -1}
				if tc.stamped {
					// A kernel time is wall clock only.
					meta.kernel = p.expiry.Add(tc.arrived).Round(0)
				}
				if tc.wrote != 0 {
					p.wrote.Store(p.send.Add(tc.wrote).UnixNano())
				}
				e.handleReplyMsg(e.shards[0], echoReply(p.seq, tc.n), meta, &net.UDPAddr{IP: net.IP(target.AsSlice())}, p.expiry.Add(tc.offset), proto4, 0)
				r := <-done

				got := outcome{successes: r.Successes, failures: r.Failures, late: e.LateReplies(), rejected: e.RejectedReplies(), readDelays: e.ReadDelays().Total(), writeDelays: e.WriteDelays().Total()}
				if got != tc.expected {
					t.Errorf("got %+v, want %+v", got, tc.expected)
				}
				if tc.expected.successes == 1 && (tc.wrote != 0 || tc.rtt != 0) {
					if len(r.RTTs) != 1 || r.RTTs[0] != tc.rtt {
						t.Errorf("RTTs %v, want [%v]", r.RTTs, tc.rtt)
					}
				}
				for _, rtt := range r.RTTs {
					if rtt > timeout {
						t.Errorf("RTT %v is past the %v timeout", rtt, timeout)
					}
				}
			})
		})
	}
}

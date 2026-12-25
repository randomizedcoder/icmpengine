package icmpengine

import (
	"context"
	"errors"
	"net/netip"
	"runtime"
	"slices"
	"testing"
	"testing/synctest"
	"time"
)

// TestSinglePending checks that the packets of a Ping can take turns with one
// tracker entry: nothing meant for one packet may touch a later one. Each row
// is one Ping in synctest's time, so the duration tells which packet a timeout
// or a reply was counted for.
func TestSinglePending(t *testing.T) {
	const (
		ms      = time.Millisecond
		firstPk = sequence(100) // wire sequence of packet 0
	)
	target := netip.MustParseAddr("192.0.2.1")
	type outcome struct {
		successes, failures int
		icmpErrors          []int // the packets with an ICMP error
		took                time.Duration
		err                 error
	}
	always := func(rtt time.Duration) func(netip.Addr, int) (time.Duration, bool) {
		return func(netip.Addr, int) (time.Duration, bool) { return rtt, true }
	}
	// only answers packet i alone.
	only := func(i int, rtt time.Duration) func(netip.Addr, int) (time.Duration, bool) {
		return func(_ netip.Addr, n int) (time.Duration, bool) { return rtt, n == i }
	}
	icmpErr := func(e *Engine, seq sequence) {
		e.handleICMPError(e.shards[0], icmpErrorEvent{dst: target, seq: seq, hasSeq: true, err: ICMPError{Kind: Unreachable}})
	}
	tests := []struct {
		description string
		count       int
		payload     int // 0: no nonce, so an injected reply or error is taken as real
		reply       func(netip.Addr, int) (time.Duration, bool)
		at          time.Duration // when to call inject, if set
		inject      func(e *Engine, cancel context.CancelFunc)
		expected    outcome // the timeout is 10 ms
	}{
		{
			description: "positive: 100 packets, all answered",
			count:       100,
			reply:       always(ms),
			expected:    outcome{successes: 100, took: 100 * ms},
		},
		{
			description: "positive: packets answered and lost in turn",
			count:       100,
			reply:       func(_ netip.Addr, i int) (time.Duration, bool) { return ms, i%2 == 0 },
			expected:    outcome{successes: 50, failures: 50, took: 50*ms + 50*10*ms},
		},
		{
			description: "negative: the expirer wakes for packet 0 when packet 1 has the entry",
			count:       2,
			reply:       only(0, 5*ms),
			expected:    outcome{successes: 1, failures: 1, took: 5*ms + 10*ms},
		},
		{
			description: "boundary: count 0",
			count:       0,
			reply:       always(ms),
			expected:    outcome{},
		},
		{
			description: "boundary: count 1",
			count:       1,
			reply:       always(ms),
			expected:    outcome{successes: 1, took: ms},
		},
		{
			description: "boundary: count 65535, every sequence number used once",
			count:       maxSequence,
			reply:       always(time.Microsecond),
			expected:    outcome{successes: maxSequence, took: maxSequence * time.Microsecond},
		},
		{
			description: "corner: late reply to packet 0 while packet 1 waits",
			count:       2,
			at:          12 * ms,
			inject: func(e *Engine, _ context.CancelFunc) {
				e.handleBatch(e.shards[0], []rxMsg{{b: echoReply(firstPk, echoHeaderLen), addr: target}}, time.Now(), proto4, 0, newBatchScratch(1))
			},
			expected: outcome{failures: 2, took: 20 * ms},
		},
		{
			description: "corner: unverified ICMP error on packet 0, packet 1 times out",
			count:       2,
			payload:     DefaultPayloadSize,
			at:          5 * ms,
			inject:      func(e *Engine, _ context.CancelFunc) { icmpErr(e, firstPk) },
			expected:    outcome{failures: 2, icmpErrors: []int{0}, took: 20 * ms},
		},
		{
			description: "corner: canceled with packet 1 outstanding",
			count:       3,
			reply:       only(0, ms),
			at:          5 * ms,
			inject:      func(_ *Engine, cancel context.CancelFunc) { cancel() },
			expected:    outcome{successes: 1, took: 5 * ms, err: context.Canceled},
		},
		{
			description: "corner: the fake success of packet 0 fires when packet 1 has the entry",
			count:       2,
			reply:       only(0, 8*ms),
			at:          5 * ms,
			inject:      func(e *Engine, _ context.CancelFunc) { icmpErr(e, firstPk) },
			expected:    outcome{failures: 2, icmpErrors: []int{0}, took: 5*ms + 10*ms},
		},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				e := quietEngine(t, tc.reply)
				defer func() { _ = e.Close() }()
				e.seqNext.Store(uint32(firstPk))
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				if tc.inject != nil {
					time.AfterFunc(tc.at, func() { tc.inject(e, cancel) })
				}

				r, err := e.Ping(ctx, target, tc.count, 0, PingTimeout(10*ms), PayloadSize(tc.payload))
				got := outcome{successes: r.Successes, failures: r.Failures, took: r.Duration, err: err}
				for _, ie := range r.ICMPErrors {
					got.icmpErrors = append(got.icmpErrors, ie.Seq)
				}
				if !errors.Is(got.err, tc.expected.err) || got.successes != tc.expected.successes || got.failures != tc.expected.failures ||
					got.took != tc.expected.took || !slices.Equal(got.icmpErrors, tc.expected.icmpErrors) {
					t.Errorf("got %+v, want %+v", got, tc.expected)
				}
				if r.OutOfOrder != 0 {
					t.Errorf("%d out of order, want 0", r.OutOfOrder)
				}
				time.Sleep(time.Second)
				synctest.Wait()
				checkShardsEmpty(t, e)
			})
		})
	}
}

// TestPingBytes checks what a Ping allocates for each of its packets: the RTT
// and the hop limit in the result, 16 bytes, and nothing else. In fake-success
// mode the expirer runs out of work after every packet, and starting it again
// is another 24 bytes.
func TestPingBytes(t *testing.T) {
	if IsRaceEnabled {
		t.Skip("allocations differ under the race detector")
	}
	const (
		perPacket = 16 + 24 + 1 // 1 for rounding up to a size class
		base      = 16 << 10    // for the Ping itself, and what the runtime does meanwhile
	)
	tests := []struct {
		description string
		count       int
		expected    uint64 // at most
	}{
		{description: "boundary: count 0", count: 0, expected: base},
		{description: "boundary: count 1", count: 1, expected: base},
		{description: "positive: count 1000", count: 1000, expected: base + perPacket*1000},
		{description: "boundary: count 65535", count: maxSequence, expected: base + perPacket*maxSequence},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			e, err := New(WithFakeSuccess(true))
			if err != nil {
				t.Fatal(err)
			}
			if err := e.Start(context.Background()); err != nil {
				t.Fatal(err)
			}
			defer func() { _ = e.Close() }()
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			r, err := e.Ping(context.Background(), netip.MustParseAddr("192.0.2.1"), tc.count, 0)
			runtime.ReadMemStats(&after)
			if err != nil || r.Successes != tc.count {
				t.Fatalf("%d successes, %v; want %d", r.Successes, err, tc.count)
			}
			if got := after.TotalAlloc - before.TotalAlloc; got > tc.expected {
				t.Errorf("%d bytes for %d packets, want at most %d", got, tc.count, tc.expected)
			}
		})
	}
}

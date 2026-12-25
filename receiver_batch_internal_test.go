package icmpengine

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"
)

// TestHandleBatch feeds one batch of replies, read 250 ms after their
// requests' expiry, to the batch matcher, and the same replies one at a time
// to handleReplyMsg: both must give each Ping the same outcome and count the
// same late, rejected and read-delayed replies. Each row is one position in
// the batch.
func TestHandleBatch(t *testing.T) {
	const (
		timeout = time.Second
		readAt  = 250 * time.Millisecond // after the expiry
		targets = 6
	)
	addr := func(i int) netip.Addr { return netip.MustParseAddr(fmt.Sprintf("192.0.2.%d", i+1)) }
	// at is a kernel time relative to the expiry; nil for none.
	at := func(d time.Duration) *time.Duration { return &d }
	type pos struct {
		description string
		target      int            // whose request the reply names
		seqOffset   int            // added to the request's sequence
		n           int            // reply length; the request is 8 bytes
		arrived     *time.Duration // kernel time relative to the expiry
		expected    string         // that target's outcome; "" if another row decides it
	}
	rows := []pos{
		{"positive: arrived before the expiry (stamped), read 250 ms after", 0, 0, 8, at(-time.Millisecond), "success"},
		{"negative: no kernel time, read after the expiry", 1, 0, 8, nil, "failure"},
		{"negative: arrived 1 ns after the expiry", 2, 0, 8, at(time.Nanosecond), "failure"},
		{"negative: wrong length is rejected", 3, 0, 9, at(-time.Millisecond), "failure"},
		{"corner: an unknown sequence is ignored", 4, 1, 8, at(-time.Millisecond), "failure"},
		{"corner: a duplicate of the first reply is ignored", 0, 0, 8, at(-time.Millisecond), ""},
		{"corner: too short to parse", 0, 0, 7, at(-time.Millisecond), ""},
		{"boundary: arrived exactly at the expiry", 5, 0, 8, at(0), "success"},
	}
	type counts struct{ late, rejected, readDelays, writeDelays uint64 }
	// Read delays: positions 0, 2 and 7 matched with a kernel time. Write
	// delays: the successes (positions 0 and 7); every request was written
	// 1 ms after registration.
	want := counts{late: 2, rejected: 1, readDelays: 3, writeDelays: 2}

	for _, mode := range []string{"batch", "one at a time"} {
		t.Run(mode, func(t *testing.T) {
			results := make([]Result, targets)
			var got counts
			synctest.Test(t, func(t *testing.T) {
				e, err := New(WithFakeSuccess(true), WithTimeout(timeout))
				if err != nil {
					t.Fatalf("New: %v", err)
				}
				e.responder = func(netip.Addr, int) (time.Duration, bool) { return 0, false }
				ctx := context.Background()
				if err := e.Start(ctx); err != nil {
					t.Fatalf("Start: %v", err)
				}
				defer func() { _ = e.Close() }()
				done := make([]chan Result, targets)
				for i := range targets {
					done[i] = make(chan Result, 1)
					go func() {
						r, err := e.Ping(ctx, addr(i), 1, 0, PayloadSize(0))
						if err != nil {
							t.Errorf("Ping: %v", err)
						}
						done[i] <- r
					}()
				}
				synctest.Wait()

				e.shards[0].mu.Lock()
				byAddr := map[netip.Addr]*pending{}
				for _, p := range e.shards[0].queue.(*daryExpiry).h {
					byAddr[p.addr] = p
					p.wrote.Store(p.send.Add(time.Millisecond).UnixNano())
				}
				e.shards[0].mu.Unlock()
				if len(byAddr) != targets {
					t.Fatalf("%d outstanding requests, want %d", len(byAddr), targets)
				}
				expiry := byAddr[addr(0)].expiry
				read := expiry.Add(readAt)
				msgs := make([]rxMsg, len(rows))
				for i, r := range rows {
					p := byAddr[addr(r.target)]
					msgs[i] = rxMsg{b: echoReply(p.seq+sequence(r.seqOffset), r.n), meta: rxMeta{hopLimit: 60}, addr: addr(r.target)}
					if r.arrived != nil {
						msgs[i].meta.kernel = p.expiry.Add(*r.arrived).Round(0) // wall clock only
					}
				}
				if mode == "batch" {
					e.handleBatch(e.shards[0], msgs, read, proto4, 0, newBatchScratch(len(msgs)))
				} else {
					for _, m := range msgs {
						e.handleReplyMsg(e.shards[0], m.b, m.meta, &net.UDPAddr{IP: net.IP(m.addr.AsSlice())}, read, proto4, 0)
					}
				}
				for i := range targets {
					results[i] = <-done[i]
				}
				got = counts{e.LateReplies(), e.RejectedReplies(), e.ReadDelays().Total(), e.WriteDelays().Total()}
			})
			for _, r := range rows {
				if r.expected == "" {
					continue
				}
				t.Run(r.description, func(t *testing.T) {
					res := results[r.target]
					got := "failure"
					if res.Successes == 1 {
						got = "success"
					}
					if got != r.expected || res.Successes+res.Failures != 1 {
						t.Errorf("target %d: %d successes, %d failures; want %s", r.target, res.Successes, res.Failures, r.expected)
					}
					for i, rtt := range res.RTTs {
						// Stamped successes arrived at or 1 ms before the expiry.
						if rtt > timeout-time.Millisecond || res.HopLimits[i] != 60 {
							t.Errorf("RTT %v (timeout %v), hop limit %d (want 60)", rtt, timeout, res.HopLimits[i])
						}
					}
				})
			}
			if got != want {
				t.Errorf("counts %+v, want %+v", got, want)
			}
		})
	}
}

// TestHandleBatchAllocs checks that matching a batch allocates nothing: here
// a batch that names no outstanding request, so it can be repeated.
func TestHandleBatchAllocs(t *testing.T) {
	e, err := New(WithFakeSuccess(true))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	msgs := make([]rxMsg, 32)
	for i := range msgs {
		msgs[i] = rxMsg{b: echoReply(sequence(i), 8), meta: rxMeta{hopLimit: -1, kernel: time.Now().Round(0)}, addr: netip.MustParseAddr("192.0.2.1")}
	}
	sc := newBatchScratch(len(msgs))
	now := time.Now()
	if n := testing.AllocsPerRun(100, func() { e.handleBatch(e.shards[0], msgs, now, proto4, 0, sc) }); n != 0 {
		t.Errorf("handleBatch allocates %v times per batch, want 0", n)
	}
}

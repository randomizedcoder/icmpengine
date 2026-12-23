package icmpengine

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
)

// TestTrackerGet covers the lookup that leaves the entry in place.
func TestTrackerGet(t *testing.T) {
	var (
		addr   = mustAddr("192.0.2.1")
		other  = mustAddr("192.0.2.2")
		expiry = time.Unix(1_700_000_000, 0)
	)
	tests := []struct {
		description string
		setup       func(q expiryTracker, p *pending)
		addr        netip.Addr
		seq         sequence
		expected    bool
	}{
		{"positive: entry is found", func(q expiryTracker, p *pending) { q.push(p) }, addr, 7, true},
		{"positive: found again, so get does not remove", func(q expiryTracker, p *pending) { q.push(p); q.get(addr, 7) }, addr, 7, true},
		{"negative: empty tracker", func(expiryTracker, *pending) {}, addr, 7, false},
		{"negative: another sequence of the address", func(q expiryTracker, p *pending) { q.push(p) }, addr, 8, false},
		{"negative: the sequence under another address", func(q expiryTracker, p *pending) { q.push(p) }, other, 7, false},
		{"negative: removed entry", func(q expiryTracker, p *pending) { q.push(p); q.remove(addr, 7) }, addr, 7, false},
		{"negative: address deleted", func(q expiryTracker, p *pending) { q.push(p); q.deleteAddr(addr) }, addr, 7, false},
		{"boundary: sequence 0", func(q expiryTracker, _ *pending) { q.push(newPending(addr, 0, expiry)) }, addr, 0, true},
		{"boundary: sequence 65535", func(q expiryTracker, _ *pending) { q.push(newPending(addr, 65535, expiry)) }, addr, 65535, true},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			forEachBackend(t, func(t *testing.T, q expiryTracker) {
				p := newPending(addr, 7, expiry)
				tc.setup(q, p)
				got, ok := q.get(tc.addr, tc.seq)
				if ok != tc.expected {
					t.Fatalf("get = %v, %t; want found %t", got, ok, tc.expected)
				}
				if ok && (got.addr != tc.addr || got.seq != tc.seq) {
					t.Errorf("get returned %v seq %d, want %v seq %d", got.addr, got.seq, tc.addr, tc.seq)
				}
				if ok && tc.seq == 7 && got != p {
					t.Errorf("get returned another entry than the one pushed")
				}
			})
		})
	}
}

// TestRemoveOwned checks that an entry is removed only through the pointer
// that was pushed, so that one Ping cannot remove another's packet.
func TestRemoveOwned(t *testing.T) {
	var (
		addr   = mustAddr("192.0.2.1")
		expiry = time.Unix(1_700_000_000, 0)
	)
	tests := []struct {
		description string
		queued      bool // the entry asked about is in the tracker
		rival       bool // another entry with the same key replaced it
		expected    bool
		expectedLen int
	}{
		{"positive: own entry is removed", true, false, true, 0},
		{"negative: entry is not in the tracker", false, false, false, 0},
		{"negative: same key now belongs to another ping", true, true, false, 1},
		{"corner: never queued, another ping holds the key", false, true, false, 1},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			for _, bk := range []Backend{BackendHeap, BackendBTree, BackendDaryHeap, BackendRadix, BackendPairing, BackendTimingWheel} {
				e := sendEngine(t, WithExpiryBackend(bk))
				p := newPending(addr, 7, expiry)
				rival := newPending(addr, 7, expiry)
				if tc.queued {
					e.queue.push(p)
				}
				if tc.rival {
					e.queue.push(rival) // a duplicate key replaces the entry
				}
				e.mu.Lock()
				got := e.removeOwned(p)
				n := e.queue.len()
				e.mu.Unlock()
				if got != tc.expected || n != tc.expectedLen {
					t.Errorf("%s: removeOwned = %t with %d left, want %t with %d", bk, got, n, tc.expected, tc.expectedLen)
				}
				if q, ok := e.queue.get(addr, 7); tc.rival && (!ok || q != rival) {
					t.Errorf("%s: the other ping's entry is gone", bk)
				}
			}
		})
	}
}

// TestFreeSeq covers the choice of another sequence number when the wanted one
// is outstanding for the address.
func TestFreeSeq(t *testing.T) {
	var (
		addr   = mustAddr("192.0.2.1")
		other  = mustAddr("192.0.2.2")
		expiry = time.Unix(1_700_000_000, 0)
	)
	type result struct {
		seq  sequence
		free bool
	}
	tests := []struct {
		description string
		taken       []sequence // outstanding for addr
		takenOther  []sequence // outstanding for another address
		next        uint32     // the engine's next unreserved sequence
		want        sequence
		expected    result
	}{
		{"positive: nothing outstanding", nil, nil, 100, 5, result{5, true}},
		{"positive: other sequences outstanding", []sequence{4, 6}, nil, 100, 5, result{5, true}},
		{"positive: taken only for another address", nil, []sequence{5}, 100, 5, result{5, true}},
		{"negative: taken, next one is free", []sequence{5}, nil, 100, 5, result{100, true}},
		{"negative: taken, and so are the next two", []sequence{5, 100, 101}, nil, 100, 5, result{102, true}},
		{"boundary: the last try is free", []sequence{5, 100, 101, 102, 103, 104, 105, 106}, nil, 100, 5, result{107, true}},
		{"boundary: every try is taken", []sequence{5, 100, 101, 102, 103, 104, 105, 106, 107}, nil, 100, 5, result{107, false}},
		{"corner: the next sequence wraps", []sequence{5, 65535}, nil, 65535, 5, result{0, true}},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			e := sendEngine(t)
			e.seqNext.Store(tc.next)
			for _, s := range tc.taken {
				e.queue.push(newPending(addr, s, expiry))
			}
			for _, s := range tc.takenOther {
				e.queue.push(newPending(other, s, expiry))
			}
			e.mu.Lock()
			seq, free := e.freeSeq(addr, tc.want)
			e.mu.Unlock()
			if got := (result{seq, free}); got != tc.expected {
				t.Errorf("freeSeq = %+v, want %+v", got, tc.expected)
			}
		})
	}
}

// TestSendPacketSeqCollision checks what sendPacket does when the sequence it
// would use is outstanding for the same address in another Ping.
func TestSendPacketSeqCollision(t *testing.T) {
	var (
		addr   = mustAddr("192.0.2.1")
		expiry = time.Now().Add(time.Hour)
	)
	type result struct {
		status sendStatus
		seq    sequence
		errno  syscall.Errno
	}
	tests := []struct {
		description string
		taken       []sequence
		expected    result
	}{
		{"positive: free sequence is used", nil, result{sendOK, 5, 0}},
		{"negative: taken sequence is replaced", []sequence{5}, result{sendOK, 100, 0}},
		{"boundary: no free sequence fails the packet", []sequence{5, 100, 101, 102, 103, 104, 105, 106, 107}, result{sendFailed, 0, syscall.EADDRINUSE}},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			e := sendEngine(t)
			e.seqNext.Store(100)
			rivals := make(map[sequence]*pending)
			for _, s := range tc.taken {
				rivals[s] = newPending(addr, s, expiry)
				e.queue.push(rivals[s])
			}
			ps := pingSend{addr: addr, proto: proto4, timeout: time.Hour, base: 5, pending: make([]pending, 1)}

			status, ie, err := e.sendPacket(&ps, 0, true)
			if err != nil {
				t.Fatalf("sendPacket: %v", err)
			}
			got := result{status: status}
			if status == sendOK {
				got.seq = ps.pending[0].seq
			}
			if ie != nil {
				got.errno = ie.Errno
			}
			if got != tc.expected {
				t.Errorf("sendPacket = %+v, want %+v", got, tc.expected)
			}
			for s, rival := range rivals {
				if q, ok := e.queue.get(addr, s); !ok || q != rival {
					t.Errorf("the other ping's entry for sequence %d was replaced", s)
				}
			}
			if wantSent := map[bool]int{true: 1, false: 0}[status == sendOK]; ps.sent != wantSent {
				t.Errorf("sent = %d, want %d", ps.sent, wantSent)
			}
		})
	}
}

// TestConcurrentPingsSameAddress runs several Pings to one address at once.
// Each must get its own results, and nothing may be left in the tracker.
func TestConcurrentPingsSameAddress(t *testing.T) {
	tests := []struct {
		description string
		addr        string
		pings       int
		count       int
		expected    int // successes per Ping
	}{
		{"boundary: one ping", "192.0.2.1", 1, 3, 3},
		{"positive: two pings", "192.0.2.1", 2, 3, 3},
		{"positive: many pings", "192.0.2.1", 64, 3, 3},
		{"positive: ipv6", "2001:db8::1", 16, 3, 3},
		{"boundary: one packet each", "192.0.2.1", 64, 1, 1},
		{"corner: no packets", "192.0.2.1", 4, 0, 0},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			for _, bk := range []Backend{BackendHeap, BackendBTree, BackendDaryHeap, BackendRadix, BackendPairing, BackendTimingWheel} {
				synctest.Test(t, func(t *testing.T) {
					e, err := New(WithFakeSuccess(true), WithTimeout(time.Second), WithExpiryBackend(bk))
					if err != nil {
						t.Fatalf("New: %v", err)
					}
					// Every packet is answered after 10 ms, so the Pings overlap.
					e.responder = func(netip.Addr, int) (time.Duration, bool) { return 10 * time.Millisecond, true }
					ctx := context.Background()
					if err := e.Start(ctx); err != nil {
						t.Fatalf("Start: %v", err)
					}
					defer func() { _ = e.Close() }()

					addr := mustAddr(tc.addr)
					start := time.Now()
					var wg sync.WaitGroup
					for range tc.pings {
						wg.Go(func() {
							r, err := e.Ping(ctx, addr, tc.count, 0)
							if err != nil {
								t.Errorf("%s: Ping: %v", bk, err)
							}
							if r.Successes != tc.expected || r.Failures != 0 || r.OutOfOrder != 0 {
								t.Errorf("%s: successes=%d failures=%d outOfOrder=%d, want %d/0/0",
									bk, r.Successes, r.Failures, r.OutOfOrder, tc.expected)
							}
						})
					}
					wg.Wait()
					// One after the other would take pings × count × 10 ms.
					if got, want := time.Since(start), time.Duration(tc.count)*10*time.Millisecond; got != want {
						t.Errorf("%s: took %v, want %v: the pings did not run at the same time", bk, got, want)
					}
					e.mu.Lock()
					defer e.mu.Unlock()
					if n, a, idx := e.queue.len(), len(e.active), trackerIndexLen(t, e.queue); n != 0 || a != 0 || idx != 0 {
						t.Errorf("%s: left behind: %d entries, %d active addresses, %d indexed addresses", bk, n, a, idx)
					}
				})
			}
		})
	}
}

// TestConcurrentPingsIndependent checks that one Ping ending (cancelled, or
// timed out) leaves another Ping to the same address untouched.
func TestConcurrentPingsIndependent(t *testing.T) {
	addr := mustAddr("192.0.2.1")
	const rtt = 500 * time.Millisecond
	type outcome struct {
		successes, failures int
		cancelled           bool
	}
	tests := []struct {
		description string
		aTimeout    time.Duration // 0: the engine's 1 s
		aCancel     time.Duration // 0: never
		expectedA   outcome
		expectedB   outcome
	}{
		{"positive: both are answered", 0, 0, outcome{1, 0, false}, outcome{1, 0, false}},
		{"negative: A is cancelled while B waits", 0, 100 * time.Millisecond, outcome{0, 0, true}, outcome{1, 0, false}},
		{"negative: A times out while B waits", 100 * time.Millisecond, 0, outcome{0, 1, false}, outcome{1, 0, false}},
		{"boundary: A is cancelled as the replies arrive", 0, rtt, outcome{}, outcome{1, 0, false}},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				e, err := New(WithFakeSuccess(true), WithTimeout(time.Second))
				if err != nil {
					t.Fatalf("New: %v", err)
				}
				e.responder = func(netip.Addr, int) (time.Duration, bool) { return rtt, true }
				ctx := context.Background()
				if err := e.Start(ctx); err != nil {
					t.Fatalf("Start: %v", err)
				}
				defer func() { _ = e.Close() }()

				actx, cancel := context.WithCancel(ctx)
				defer cancel()
				if tc.aCancel > 0 {
					time.AfterFunc(tc.aCancel, cancel)
				}
				run := func(ctx context.Context, opts ...PingOption) chan outcome {
					ch := make(chan outcome, 1)
					go func() {
						r, err := e.Ping(ctx, addr, 1, 0, opts...)
						ch <- outcome{r.Successes, r.Failures, errors.Is(err, context.Canceled)}
					}()
					return ch
				}
				var aOpts []PingOption
				if tc.aTimeout > 0 {
					aOpts = append(aOpts, PingTimeout(tc.aTimeout))
				}
				a, b := run(actx, aOpts...), run(ctx)
				gotA, gotB := <-a, <-b

				// At the boundary either result is right for A; B's is not in doubt.
				if tc.expectedA != (outcome{}) && gotA != tc.expectedA {
					t.Errorf("A = %+v, want %+v", gotA, tc.expectedA)
				}
				if gotB != tc.expectedB {
					t.Errorf("B = %+v, want %+v", gotB, tc.expectedB)
				}
				synctest.Wait()
				e.mu.Lock()
				defer e.mu.Unlock()
				if n, a := e.queue.len(), len(e.active); n != 0 || a != 0 {
					t.Errorf("left behind: %d entries, %d active addresses", n, a)
				}
			})
		})
	}
}

// TestActiveAddressCount checks that the tracker forgets an address only when
// the last Ping to it ends.
func TestActiveAddressCount(t *testing.T) {
	addr := mustAddr("192.0.2.1")
	tests := []struct {
		description string
		register    int
		finish      int
		expected    int // addresses the tracker still knows
	}{
		{"positive: the only ping ends", 1, 1, 0},
		{"positive: every ping ends", 3, 3, 0},
		{"negative: one of two is left", 2, 1, 1},
		{"boundary: none has ended", 2, 0, 1},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			e := sendEngine(t)
			e.available = map[protocol]bool{proto4: true}
			sends := make([]pingSend, tc.register)
			for i := range sends {
				if _, err := e.registerPing(addr, proto4); err != nil {
					t.Fatalf("registerPing: %v", err)
				}
				sends[i] = pingSend{addr: addr, proto: proto4, timeout: time.Hour, base: sequence(i), pending: make([]pending, 1)} //nolint:gosec // small
				if st, _, err := e.sendPacket(&sends[i], 0, true); st != sendOK || err != nil {
					t.Fatalf("sendPacket = %v, %v", st, err)
				}
			}
			for i := range tc.finish {
				e.finishPing(&sends[i])
			}
			e.mu.Lock()
			idx, n, active := trackerIndexLen(t, e.queue), e.queue.len(), e.active[addr]
			e.mu.Unlock()
			if idx != tc.expected || n != tc.register-tc.finish || active != tc.register-tc.finish {
				t.Errorf("indexed addresses=%d entries=%d active=%d, want %d/%d/%d",
					idx, n, active, tc.expected, tc.register-tc.finish, tc.register-tc.finish)
			}
			for i := tc.finish; i < tc.register; i++ {
				e.finishPing(&sends[i]) // balance pingersWG
			}
		})
	}
}

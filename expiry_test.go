package icmpengine

import (
	"math/rand/v2"
	"net/netip"
	"slices"
	"testing"
	"time"
)

func mustAddr(s string) netip.Addr {
	a, err := netip.ParseAddr(s)
	if err != nil {
		panic(err)
	}
	return a
}

func newPending(addr netip.Addr, seq sequence, expiry time.Time) *pending {
	return &pending{addr: addr, seq: seq, send: expiry.Add(-time.Second), expiry: expiry}
}

// pushOver pushes p, replacing an entry with the same (addr, seq).
func pushOver(q expiryTracker, p *pending) {
	removeKey(q, p.addr, p.seq)
	q.tryPush(p)
}

// removeKey removes and returns the entry for (addr, seq), if there is one.
func removeKey(q expiryTracker, addr netip.Addr, seq sequence) (*pending, bool) {
	p, ok := q.get(addr, seq)
	return p, ok && q.removeEntry(p)
}

// trackerBackends is every runtime-selectable expiry backend. The correctness
// tests below run against all of them so every structure stays in lockstep.
var trackerBackends = []Backend{
	BackendHeap, BackendBTree, BackendDaryHeap, BackendRadix, BackendPairing, BackendTimingWheel,
}

// forEachBackend runs fn against a fresh tracker for every backend, as subtests.
func forEachBackend(t *testing.T, fn func(t *testing.T, q expiryTracker)) {
	t.Helper()
	for _, b := range trackerBackends {
		t.Run(b.String(), func(t *testing.T) { fn(t, newExpiryTracker(b)) })
	}
}

// TestDefaultBackend verifies New (with no WithExpiryBackend) uses the d-ary heap.
func TestDefaultBackend(t *testing.T) {
	e, err := New()
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if _, ok := e.shards[0].queue.(*daryExpiry); !ok {
		t.Fatalf("default queue = %T, want *daryExpiry", e.shards[0].queue)
	}
}

// TestTrackerPeekOrder verifies peek always returns the soonest expiry,
// regardless of insertion order.
func TestTrackerPeekOrder(t *testing.T) {
	forEachBackend(t, func(t *testing.T, q expiryTracker) {
		base := time.Unix(1_700_000_000, 0)
		ip := mustAddr("127.0.0.1")

		// Insert out of expiry order.
		pushOver(q, newPending(ip, 2, base.Add(200*time.Millisecond)))
		pushOver(q, newPending(ip, 0, base.Add(0)))
		pushOver(q, newPending(ip, 1, base.Add(100*time.Millisecond)))

		if q.len() != 3 {
			t.Fatalf("len = %d, want 3", q.len())
		}

		// Peek/remove should yield ascending expiry: seq 0,1,2.
		for want := range sequence(3) {
			p, ok := q.peek()
			if !ok {
				t.Fatalf("peek returned !ok at want=%d", want)
			}
			if p.seq != want {
				t.Fatalf("peek seq = %d, want %d", p.seq, want)
			}
			got, ok := removeKey(q, p.addr, p.seq)
			if !ok || got.seq != want {
				t.Fatalf("remove seq = %d ok=%t, want %d", got.seq, ok, want)
			}
		}
		if q.len() != 0 {
			t.Fatalf("len = %d after draining, want 0", q.len())
		}
		if _, ok := q.peek(); ok {
			t.Fatal("peek on empty tracker returned ok=true")
		}
	})
}

// TestTrackerRemoveMiddle removes an interior element and checks ordering holds.
func TestTrackerRemoveMiddle(t *testing.T) {
	forEachBackend(t, func(t *testing.T, q expiryTracker) {
		base := time.Unix(1_700_000_000, 0)
		ip := mustAddr("::1")

		for i := range sequence(5) {
			pushOver(q, newPending(ip, i, base.Add(time.Duration(i)*time.Millisecond)))
		}

		if _, ok := removeKey(q, ip, 2); !ok {
			t.Fatal("remove(seq=2) ok=false")
		}
		if _, ok := removeKey(q, ip, 2); ok {
			t.Fatal("double remove(seq=2) ok=true")
		}

		var got []sequence
		for {
			p, ok := q.peek()
			if !ok {
				break
			}
			got = append(got, p.seq)
			removeKey(q, p.addr, p.seq)
		}
		want := []sequence{0, 1, 3, 4}
		if len(got) != len(want) {
			t.Fatalf("drained %v, want %v", got, want)
		}
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("drained %v, want %v", got, want)
			}
		}
	})
}

// TestTrackerDeleteAddr removes all of one address without touching another.
func TestTrackerDeleteAddr(t *testing.T) {
	forEachBackend(t, func(t *testing.T, q expiryTracker) {
		base := time.Unix(1_700_000_000, 0)
		v4 := mustAddr("127.0.0.1")
		v6 := mustAddr("::1")

		for i := range sequence(3) {
			pushOver(q, newPending(v4, i, base.Add(time.Duration(i)*time.Millisecond)))
			pushOver(q, newPending(v6, i, base.Add(time.Duration(i)*time.Millisecond)))
		}
		if q.len() != 6 {
			t.Fatalf("len = %d, want 6", q.len())
		}

		q.deleteAddr(v4)
		if q.len() != 3 {
			t.Fatalf("len = %d after deleteAddr(v4), want 3", q.len())
		}
		if _, ok := removeKey(q, v4, 0); ok {
			t.Fatal("v4 entry still present after deleteAddr")
		}
		if _, ok := removeKey(q, v6, 0); !ok {
			t.Fatal("v6 entry missing after deleteAddr(v4)")
		}

		// deleteAddr on an unknown address is a no-op.
		q.deleteAddr(mustAddr("10.0.0.1"))
	})
}

// TestTrackerDifferential races each backend against a trusted reference heap
// over thousands of random push/remove/deleteAddr operations with heterogeneous
// expiries, asserting that len() and the exact peek() expiry agree at every step.
// This is the real safety net for the intricate radix and wheel backends.
func TestTrackerDifferential(t *testing.T) {
	base := time.Unix(1_700_000_000, 0)
	type key struct {
		addr netip.Addr
		seq  sequence
	}

	for _, b := range trackerBackends {
		t.Run(b.String(), func(t *testing.T) {
			rng := rand.New(rand.NewPCG(0x1234, 0x5678))
			ref := newHeapExpiry()
			got := newExpiryTracker(b)
			live := make(map[key]bool)
			var liveList []key

			// A copy of the fields the trackers read; wrote is not one.
			clone := func(p *pending) *pending {
				return &pending{addr: p.addr, seq: p.seq, send: p.send, expiry: p.expiry}
			}
			pruneAddr := func(a netip.Addr) {
				out := liveList[:0]
				for _, k := range liveList {
					if k.addr == a {
						delete(live, k)
					} else {
						out = append(out, k)
					}
				}
				liveList = out
			}

			for i := range 8000 {
				op := rng.IntN(4)
				if len(liveList) == 0 {
					op = 0 // must push when empty
				}
				switch op {
				case 0, 1: // push (bias toward growth); overwrite if key already live
					addr := netip.AddrFrom4([4]byte{10, 0, byte(rng.IntN(6)), byte(rng.IntN(6))})
					seq := sequence(rng.IntN(12))
					exp := base.Add(time.Duration(rng.Int64N(int64(2 * time.Hour))))
					p := &pending{addr: addr, seq: seq, send: base, expiry: exp}
					pushOver(ref, clone(p))
					pushOver(got, clone(p))
					k := key{addr, seq}
					if !live[k] {
						live[k] = true
						liveList = append(liveList, k)
					}
				case 2: // remove a random live key
					idx := rng.IntN(len(liveList))
					k := liveList[idx]
					removeKey(ref, k.addr, k.seq)
					removeKey(got, k.addr, k.seq)
					delete(live, k)
					liveList[idx] = liveList[len(liveList)-1]
					liveList = liveList[:len(liveList)-1]
				case 3: // deleteAddr of a random live addr
					a := liveList[rng.IntN(len(liveList))].addr
					ref.deleteAddr(a)
					got.deleteAddr(a)
					pruneAddr(a)
				}

				if got.len() != ref.len() {
					t.Fatalf("op %d: len = %d, want %d", i, got.len(), ref.len())
				}
				rp, rok := ref.peek()
				gp, gok := got.peek()
				if rok != gok {
					t.Fatalf("op %d: peek ok = %t, want %t (len %d)", i, gok, rok, ref.len())
				}
				if rok && !gp.expiry.Equal(rp.expiry) {
					t.Fatalf("op %d: peek expiry = %s, want %s", i, gp.expiry, rp.expiry)
				}
			}
		})
	}
}

// TestTrackerPushDuplicate verifies a re-pushed (addr,seq) overwrites cleanly.
func TestTrackerPushDuplicate(t *testing.T) {
	forEachBackend(t, func(t *testing.T, q expiryTracker) {
		base := time.Unix(1_700_000_000, 0)
		ip := mustAddr("127.0.0.1")

		pushOver(q, newPending(ip, 7, base.Add(500*time.Millisecond)))
		pushOver(q, newPending(ip, 7, base.Add(10*time.Millisecond))) // overwrite, earlier expiry

		if q.len() != 1 {
			t.Fatalf("len = %d after duplicate push, want 1", q.len())
		}
		p, ok := q.peek()
		if !ok {
			t.Fatal("peek ok=false")
		}
		if p.expiry != base.Add(10*time.Millisecond) {
			t.Fatalf("duplicate push did not overwrite expiry: got %s", p.expiry)
		}
	})
}

// TestTrackerTryPush checks that a push never replaces an entry.
func TestTrackerTryPush(t *testing.T) {
	var (
		base = time.Unix(1_700_000_000, 0)
		ip   = mustAddr("192.0.2.1")
		ip2  = mustAddr("192.0.2.2")
	)
	type result struct {
		pushed bool // the last push
		found  bool // get returns the last entry pushed
		first  bool // get returns the first entry pushed
		length int
	}
	tests := []struct {
		description string
		entries     []*pending // pushed in this order
		remove      bool       // remove the first before pushing the last
		expected    result
	}{
		{"positive: an empty tracker", []*pending{newPending(ip, 7, base)}, false, result{true, true, true, 1}},
		{"positive: same address, another sequence", []*pending{newPending(ip, 7, base), newPending(ip, 8, base)}, false, result{true, true, true, 2}},
		{"negative: the same key is outstanding, later expiry", []*pending{newPending(ip, 7, base), newPending(ip, 7, base.Add(time.Second))}, false, result{false, false, true, 1}},
		{"negative: the same key is outstanding, sooner expiry", []*pending{newPending(ip, 7, base), newPending(ip, 7, base.Add(-time.Second))}, false, result{false, false, true, 1}},
		{"boundary: sequences 0 and 65535", []*pending{newPending(ip, 0, base), newPending(ip, 65535, base)}, false, result{true, true, true, 2}},
		{"corner: the same key after its removal", []*pending{newPending(ip, 7, base), newPending(ip, 7, base)}, true, result{true, true, false, 1}},
		{"corner: same sequence, another address", []*pending{newPending(ip, 7, base), newPending(ip2, 7, base)}, false, result{true, true, true, 2}},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			forEachBackend(t, func(t *testing.T, q expiryTracker) {
				first, last := tc.entries[0], tc.entries[len(tc.entries)-1]
				var got result
				for i, p := range tc.entries {
					if tc.remove && i == len(tc.entries)-1 {
						q.removeEntry(first)
					}
					got.pushed = q.tryPush(p)
				}
				has := func(p *pending) bool { x, ok := q.get(p.addr, p.seq); return ok && x == p }
				got.found, got.first, got.length = has(last), has(first), q.len()
				if got != tc.expected {
					t.Errorf("got %+v, want %+v", got, tc.expected)
				}
				if soonest, ok := q.peek(); !ok || soonest.expiry != base {
					t.Errorf("peek = %+v, %t; want the entry that expires at %s", soonest, ok, base)
				}
			})
		})
	}
}

// TestTrackerRemoveEntry checks that an entry is removed only through the
// pointer that was pushed, so that one Ping cannot remove another's packet,
// and that the others still leave in order.
func TestTrackerRemoveEntry(t *testing.T) {
	var (
		base = time.Unix(1_700_000_000, 0)
		ip   = mustAddr("192.0.2.1")
	)
	three := func(q expiryTracker) (ps [3]*pending) {
		for i := range ps {
			ps[i] = newPending(ip, sequence(i), base.Add(time.Duration(i)*time.Second)) //nolint:gosec // small
			q.tryPush(ps[i])
		}
		return ps
	}
	tests := []struct {
		description string
		run         func(q expiryTracker) []bool // what each removeEntry reported
		expected    []bool
		left        []sequence // what the tracker still holds, soonest first
	}{
		{
			description: "positive: the soonest of 3",
			run:         func(q expiryTracker) []bool { return []bool{q.removeEntry(three(q)[0])} },
			expected:    []bool{true},
			left:        []sequence{1, 2},
		},
		{
			description: "positive: the middle one of 3",
			run:         func(q expiryTracker) []bool { return []bool{q.removeEntry(three(q)[1])} },
			expected:    []bool{true},
			left:        []sequence{0, 2},
		},
		{
			description: "negative: never pushed, its key unknown",
			run: func(q expiryTracker) []bool {
				three(q)
				return []bool{q.removeEntry(newPending(ip, 9, base))}
			},
			expected: []bool{false},
			left:     []sequence{0, 1, 2},
		},
		{
			description: "negative: never pushed, an empty tracker",
			run:         func(q expiryTracker) []bool { return []bool{q.removeEntry(newPending(ip, 9, base))} },
			expected:    []bool{false},
		},
		{
			description: "negative: the same entry twice",
			run: func(q expiryTracker) []bool {
				p := three(q)[2]
				return []bool{q.removeEntry(p), q.removeEntry(p)}
			},
			expected: []bool{true, false},
			left:     []sequence{0, 1},
		},
		{
			description: "boundary: the only entry",
			run: func(q expiryTracker) []bool {
				p := newPending(ip, 0, base)
				q.tryPush(p)
				return []bool{q.removeEntry(p)}
			},
			expected: []bool{true},
		},
		{
			description: "corner: the key now belongs to another ping's entry",
			run: func(q expiryTracker) []bool {
				p := newPending(ip, 7, base)
				q.tryPush(p)
				first := q.removeEntry(p)
				q.tryPush(newPending(ip, 7, base))
				return []bool{first, q.removeEntry(p)}
			},
			expected: []bool{true, false},
			left:     []sequence{7},
		},
		{
			description: "corner: never pushed, another ping holds the key",
			run: func(q expiryTracker) []bool {
				q.tryPush(newPending(ip, 7, base))
				return []bool{q.removeEntry(newPending(ip, 7, base))}
			},
			expected: []bool{false},
			left:     []sequence{7},
		},
		{
			description: "corner: after deleteAddr for its address",
			run: func(q expiryTracker) []bool {
				p := three(q)[1]
				q.deleteAddr(ip)
				return []bool{q.removeEntry(p)}
			},
			expected: []bool{false},
		},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			forEachBackend(t, func(t *testing.T, q expiryTracker) {
				if got := tc.run(q); !slices.Equal(got, tc.expected) {
					t.Errorf("removeEntry = %v, want %v", got, tc.expected)
				}
				if q.len() != len(tc.left) {
					t.Errorf("len = %d, want %d", q.len(), len(tc.left))
				}
				var left []sequence
				for p, ok := q.peek(); ok; p, ok = q.peek() {
					left = append(left, p.seq)
					if !q.removeEntry(p) {
						t.Fatalf("the soonest entry, %d, could not be removed", p.seq)
					}
				}
				if !slices.Equal(left, tc.left) {
					t.Errorf("left %v, want %v", left, tc.left)
				}
			})
		})
	}
}

// trackerIndexLen reports how many addresses q's index knows.
func trackerIndexLen(t *testing.T, q expiryTracker) int {
	t.Helper()
	switch q := q.(type) {
	case *heapExpiry:
		return len(q.index)
	case *btreeExpiry:
		return len(q.index)
	case *daryExpiry:
		return len(q.index)
	case *radixExpiry:
		return len(q.index)
	case *pairingExpiry:
		return len(q.index)
	case *wheelExpiry:
		return len(q.index)
	}
	t.Fatalf("unknown tracker %T", q)
	return 0
}

// trackerFreeLen reports the longest free list q keeps (0 for the backends
// that have none).
func trackerFreeLen(q expiryTracker) int {
	switch q := q.(type) {
	case *radixExpiry:
		return max(len(q.freeInner.nodes), len(q.freeLeaf.nodes), len(q.freeEntry.nodes))
	case *pairingExpiry:
		return len(q.free.nodes)
	case *wheelExpiry:
		return len(q.free.nodes)
	}
	return 0
}

// TestTrackerIndexRetention covers the bookkeeping the backends keep between
// operations so that steady-state pushes allocate nothing: an address stays
// indexed until deleteAddr, and removed nodes wait on a bounded free list.
// Neither may change what the tracker returns or grow without bound.
func TestTrackerIndexRetention(t *testing.T) {
	base := time.Unix(1_700_000_000, 0)
	ip := mustAddr("192.0.2.1")
	type result struct {
		found    bool // the row's last remove found an entry
		second   bool // ...and it was the second pending pushed
		length   int  // q.len() at the end
		indexed  int  // addresses left in the index
		freeOver bool // a free list grew past freeListCap
	}
	tests := []struct {
		description string
		run         func(t *testing.T, q expiryTracker) result
		expected    result
	}{
		{
			description: "positive: push, remove, push the same (addr, seq) again",
			run: func(t *testing.T, q expiryTracker) result {
				first, second := newPending(ip, 7, base), newPending(ip, 7, base.Add(time.Second))
				pushOver(q, first)
				removeKey(q, ip, 7)
				pushOver(q, second)
				got, ok := removeKey(q, ip, 7)
				return result{found: ok, second: got == second, length: q.len(), indexed: trackerIndexLen(t, q)}
			},
			expected: result{found: true, second: true, indexed: 1},
		},
		{
			description: "positive: an emptied address is found again by peek after a new push",
			run: func(t *testing.T, q expiryTracker) result {
				pushOver(q, newPending(ip, 7, base))
				removeKey(q, ip, 7)
				second := newPending(ip, 8, base.Add(time.Second))
				pushOver(q, second)
				got, ok := q.peek()
				return result{found: ok, second: got == second, length: q.len(), indexed: trackerIndexLen(t, q)}
			},
			expected: result{found: true, second: true, length: 1, indexed: 1},
		},
		{
			description: "negative: remove from an address whose entries were all removed",
			run: func(t *testing.T, q expiryTracker) result {
				pushOver(q, newPending(ip, 7, base))
				removeKey(q, ip, 7)
				_, ok := removeKey(q, ip, 7)
				return result{found: ok, length: q.len(), indexed: trackerIndexLen(t, q)}
			},
			expected: result{indexed: 1},
		},
		{
			description: "negative: remove after deleteAddr",
			run: func(t *testing.T, q expiryTracker) result {
				pushOver(q, newPending(ip, 7, base))
				q.deleteAddr(ip)
				_, ok := removeKey(q, ip, 7)
				return result{found: ok, length: q.len(), indexed: trackerIndexLen(t, q)}
			},
			expected: result{},
		},
		{
			description: "boundary: deleteAddr on an address with no entries left",
			run: func(t *testing.T, q expiryTracker) result {
				pushOver(q, newPending(ip, 7, base))
				removeKey(q, ip, 7)
				q.deleteAddr(ip)
				q.deleteAddr(ip) // and again, now that it is unknown
				_, ok := q.peek()
				return result{found: ok, length: q.len(), indexed: trackerIndexLen(t, q)}
			},
			expected: result{},
		},
		{
			description: "corner: 1,000 addresses pushed and removed once, then deleteAddr for each",
			run: func(t *testing.T, q expiryTracker) result {
				addrs := makeBenchAddrs(1000)
				for i, a := range addrs {
					pushOver(q, newPending(a, 1, base.Add(time.Duration(i)*time.Millisecond)))
				}
				for _, a := range addrs {
					removeKey(q, a, 1)
				}
				kept := trackerIndexLen(t, q)
				for _, a := range addrs {
					q.deleteAddr(a)
				}
				if kept != len(addrs) {
					t.Errorf("index held %d addresses before deleteAddr, want %d", kept, len(addrs))
				}
				return result{length: q.len(), indexed: trackerIndexLen(t, q), freeOver: trackerFreeLen(q) > freeListCap}
			},
			expected: result{},
		},
		{
			description: "corner: 2,000 distinct expiries pushed, then removed: the free lists stay capped",
			run: func(t *testing.T, q expiryTracker) result {
				for i := range 2000 {
					pushOver(q, newPending(ip, sequence(i), base.Add(time.Duration(i)*time.Hour))) //nolint:gosec // i < 2000
				}
				for i := range 2000 {
					removeKey(q, ip, sequence(i)) //nolint:gosec // i < 2000
				}
				return result{length: q.len(), indexed: trackerIndexLen(t, q), freeOver: trackerFreeLen(q) > freeListCap}
			},
			expected: result{indexed: 1},
		},
		{
			description: "corner: a recycled node carries nothing over to its next entry",
			run: func(t *testing.T, q expiryTracker) result {
				// Fill the free lists, then check order on a fresh population.
				for i := range 100 {
					pushOver(q, newPending(ip, sequence(i), base.Add(time.Duration(100-i)*time.Hour))) //nolint:gosec // i < 100
				}
				q.deleteAddr(ip)
				second := newPending(ip, 2, base.Add(time.Minute))
				pushOver(q, newPending(ip, 1, base.Add(time.Hour)))
				pushOver(q, second)
				pushOver(q, newPending(ip, 3, base.Add(2*time.Hour)))
				got, ok := q.peek()
				return result{found: ok, second: got == second, length: q.len(), indexed: trackerIndexLen(t, q)}
			},
			expected: result{found: true, second: true, length: 3, indexed: 1},
		},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			forEachBackend(t, func(t *testing.T, q expiryTracker) {
				if got := tc.run(t, q); got != tc.expected {
					t.Errorf("got %+v, want %+v", got, tc.expected)
				}
			})
		})
	}
}

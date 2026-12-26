package icmpengine

// This file defines the expiry-tracking abstraction. The engine tracks every
// outstanding ping so the expirer can find the soonest-to-expire one and the
// receiver can find one by (addr, seq), and remove it, when a reply arrives. That is a
// priority-queue-with-arbitrary-removal, and several data structures can serve
// it. expiryTracker is the seam that lets us swap and benchmark them.

import (
	"net/netip"
	"sync/atomic"
	"time"
)

// pending is one outstanding ICMP echo request awaiting a reply or timeout.
// The index field is used only by the container/heap backend (heapExpiry); the
// other backends ignore it.
type pending struct {
	addr netip.Addr
	// send is when the request was registered, under its shard's lock and
	// before it was written; its timeout counts from here.
	send   time.Time
	expiry time.Time
	// wrote is when the write of the request returned, in Unix nanoseconds
	// of wall time; 0 until then. The Ping's goroutine stores it after the
	// lock, so a receiver can see 0 for a reply it reads very quickly.
	wrote atomic.Int64
	// sink is where the Ping that sent this packet takes its result.
	sink *pingSink
	// icmpErr is an ICMP error about this packet, reported if it fails. One
	// that could not be checked against the nonce is only a hint: it waits
	// here for the timeout. Written under the lock, or by whoever removed the
	// entry before it sends the result; the Ping reads it after the result.
	icmpErr *ICMPError
	// nonce is the random value in the first 8 payload bytes of the echo
	// request, which its reply must carry (valid if hasNonce).
	nonce    uint64
	index    int    // heap-only: position in the heap, -1 once removed
	pkt      int    // index of the packet within its Ping
	wire     uint16 // length of the echo request: header and payload
	seq      sequence
	fakeDrop bool
	hasNonce bool
}

// expiryTracker stores outstanding pings ordered by expiry time. Implementations
// are NOT required to be safe for concurrent use: the Engine serializes the
// calls to each one under its shard's mutex.
type expiryTracker interface {
	// tryPush inserts p, unless an entry with its (addr, seq) is there: then it
	// reports false and changes nothing. p must not be in a tracker already.
	tryPush(p *pending) bool
	// peek returns the entry with the soonest expiry without removing it.
	peek() (*pending, bool)
	// get returns the entry for (addr, seq) without removing it.
	get(addr netip.Addr, seq sequence) (*pending, bool)
	// removeEntry removes p if p itself is in the tracker, and reports whether
	// it was. Sequence numbers wrap, so another Ping may have an entry with
	// the same (addr, seq) by now: that one stays. The address stays
	// known to the tracker, so that the next push for it reuses its
	// bookkeeping instead of allocating it again.
	removeEntry(p *pending) bool
	// deleteAddr removes every outstanding entry for addr and forgets the
	// address. Every address that was pushed must end with a deleteAddr (Ping's
	// cleanup does it), or its empty bookkeeping is kept for good.
	deleteAddr(addr netip.Addr)
	// len reports the number of outstanding entries.
	len() int
}

// Backend selects the expiry-tracking data structure used by an Engine.
type Backend int

const (
	// BackendHeap uses container/heap, a binary min-heap. Peek is O(1); push and
	// remove are O(log n). No external dependency.
	BackendHeap Backend = iota
	// BackendBTree uses github.com/google/btree. All operations are O(log n).
	BackendBTree
	// BackendDaryHeap uses an 8-ary array heap — shallower than the binary heap,
	// which benchmarks fastest on this remove-heavy workload (see BenchmarkDaryFanout).
	// It is the default: New with no WithExpiryBackend uses it.
	BackendDaryHeap
	// BackendRadix uses a fixed-base MSD radix trie over the 64-bit expiry key;
	// all operations are O(64/8)=O(8), independent of n.
	BackendRadix
	// BackendPairing uses a pairing heap (O(1) push/peek).
	BackendPairing
	// BackendTimingWheel uses a hierarchical absolute-time timing wheel with a
	// btree overflow. Do not use it under load: an insert gets slower as the
	// engine ages, because its slots are relative to the first request and grow
	// into long lists. It is kept for comparison; see docs/backends.md.
	BackendTimingWheel

	// daryFanout is the fan-out for BackendDaryHeap (8 benchmarks best; see
	// BenchmarkDaryFanout in expiry_bench_test.go).
	daryFanout = 8
)

// String implements fmt.Stringer for nicer logging and flag handling.
func (b Backend) String() string {
	switch b {
	case BackendBTree:
		return "btree"
	case BackendDaryHeap:
		return "dary"
	case BackendRadix:
		return "radix"
	case BackendPairing:
		return "pairing"
	case BackendTimingWheel:
		return "wheel"
	default:
		return "heap"
	}
}

// newExpiryTracker builds the tracker for the selected backend.
func newExpiryTracker(b Backend) expiryTracker {
	switch b {
	case BackendBTree:
		return newBTreeExpiry()
	case BackendDaryHeap:
		return newDaryExpiry(daryFanout)
	case BackendRadix:
		return newRadixExpiry()
	case BackendPairing:
		return newPairingExpiry()
	case BackendTimingWheel:
		return newWheelExpiry()
	default:
		return newHeapExpiry()
	}
}

// freeListCap bounds how many removed nodes a backend keeps for reuse.
const freeListCap = 1024

// freeList is a bounded stack of nodes a backend took out of its structure,
// so that a push reuses one instead of allocating. Callers zero a node before
// put.
type freeList[T any] struct{ nodes []*T }

// get returns a reusable node, or a new zero one.
func (f *freeList[T]) get() *T {
	n := len(f.nodes)
	if n == 0 {
		return new(T)
	}
	x := f.nodes[n-1]
	f.nodes[n-1] = nil
	f.nodes = f.nodes[:n-1]
	return x
}

// put keeps x for reuse unless the list is full.
func (f *freeList[T]) put(x *T) {
	if len(f.nodes) < freeListCap {
		f.nodes = append(f.nodes, x)
	}
}

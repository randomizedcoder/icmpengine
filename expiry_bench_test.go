package icmpengine

import (
	"cmp"
	"container/list"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"testing"
	"time"
)

// listExpiry is a container/list baseline used only for benchmarking — it is
// never compiled into the shipping library. Front == soonest expiry holds ONLY
// when pushes arrive in non-decreasing expiry order (PushBack keeps it sorted),
// which the benchmark guarantees and the engine's single fixed timeout also
// satisfies. The heap and btree backends have no such constraint, which is why
// this stays a baseline rather than a runtime backend.
type listExpiry struct {
	l     *list.List
	index map[netip.Addr]map[sequence]*list.Element
}

func newListExpiry() *listExpiry {
	return &listExpiry{
		l:     list.New(),
		index: make(map[netip.Addr]map[sequence]*list.Element),
	}
}

func (t *listExpiry) get(addr netip.Addr, seq sequence) (*pending, bool) {
	el, ok := t.index[addr][seq]
	if !ok {
		return nil, false
	}
	return el.Value.(*pending), true
}

func (t *listExpiry) tryPush(p *pending) bool {
	m, ok := t.index[p.addr]
	if !ok {
		m = make(map[sequence]*list.Element)
		t.index[p.addr] = m
	} else if _, taken := m[p.seq]; taken {
		return false
	}
	m[p.seq] = t.l.PushBack(p)
	return true
}

func (t *listExpiry) peek() (*pending, bool) {
	f := t.l.Front()
	if f == nil {
		return nil, false
	}
	return f.Value.(*pending), true
}

func (t *listExpiry) removeEntry(p *pending) bool {
	m := t.index[p.addr]
	el, ok := m[p.seq]
	if !ok || el.Value.(*pending) != p {
		return false
	}
	t.l.Remove(el)
	delete(m, p.seq)
	return true
}

func (t *listExpiry) deleteAddr(addr netip.Addr) {
	m, ok := t.index[addr]
	if !ok {
		return
	}
	for seq, el := range m {
		t.l.Remove(el)
		delete(m, seq)
	}
	delete(t.index, addr)
}

func (t *listExpiry) len() int { return t.l.Len() }

// benchBackends is the set compared by BenchmarkTracker: the two runtime
// backends plus the list baseline.
type benchBackend struct {
	name string
	make func() expiryTracker
}

// exactBackends are the runtime-selectable trackers (all correct for
// heterogeneous expiries). The list baseline is monotonic-only, appended for the
// uniform workload only.
var exactBackends = []benchBackend{
	{"heap", func() expiryTracker { return newHeapExpiry() }},
	{"btree", func() expiryTracker { return newBTreeExpiry() }},
	{"dary8", func() expiryTracker { return newDaryExpiry(daryFanout) }},
	{"radix", func() expiryTracker { return newRadixExpiry() }},
	{"pairing", func() expiryTracker { return newPairingExpiry() }},
	{"wheel", func() expiryTracker { return newWheelExpiry() }},
}

var benchBackends = append(append([]benchBackend{}, exactBackends...),
	benchBackend{"list", func() expiryTracker { return newListExpiry() }})

var mixedBackends = exactBackends

func makeBenchAddrs(n int) []netip.Addr {
	addrs := make([]netip.Addr, n)
	for i := range addrs {
		addrs[i] = netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)})
	}
	return addrs
}

// BenchmarkTracker compares the expiry backends under three workloads:
//
//   - uniform: every entry uses the same timeout, so expiries arrive in insertion
//     order (monotonic). This is the heap's — and the list's — best case, and is
//     what an engine with a single WithTimeout produces.
//   - jitter:  one timeout, but replies come back out of order, as through a
//     network with jitter: entries go in at the end and come out from anywhere.
//   - mixed:   heterogeneous per-ping timeouts (microseconds to hours) plus a
//     large resident tail of long-timeout entries, with out-of-order removals.
//     This is real fleets where some hosts answer in microseconds while
//     interplanetary pings sit outstanding for hours. Inserts land at random
//     positions in the ordered structure — the case that actually stresses it.
//
// The container/list baseline is only correct when expiries are monotonic, so it
// runs in the uniform workload only.
func BenchmarkTracker(b *testing.B) {
	b.Run("uniform", benchUniform)
	b.Run("jitter", benchJitter)
	b.Run("mixed", benchMixed)
}

func benchUniform(b *testing.B) {
	sizes := []int{1, 10, 100, 1000, 10000}
	base := time.Unix(1_700_000_000, 0)
	for _, bk := range benchBackends {
		for _, n := range sizes {
			b.Run(fmt.Sprintf("%s/N=%d", bk.name, n), func(b *testing.B) {
				addrs := makeBenchAddrs(n)
				entries := make([]*pending, n)
				q := bk.make()

				var tick int64
				for i := range n {
					entries[i] = &pending{addr: addrs[i], send: base, expiry: base.Add(time.Duration(tick) * time.Millisecond)}
					q.tryPush(entries[i])
					tick++
				}

				b.ReportAllocs()
				i := 0
				for b.Loop() {
					idx := i % n
					old := entries[idx]
					q.removeEntry(old)
					entries[idx] = &pending{addr: addrs[idx], seq: old.seq + 1, send: base, expiry: base.Add(time.Duration(tick) * time.Millisecond)}
					q.tryPush(entries[idx])
					tick++
					q.peek()
					i++
				}
			})
		}
	}
}

// jitterOrder is the order in which the replies to sends 0 to n-1 come back
// when inFlight are out at a time and the standard deviation of the delay is a
// fifth of it (200 ± 40 ms). A reply is at most four of them early or late, so
// order[i] is always below i+inFlight.
func jitterOrder(n, inFlight int) []int {
	rng := rand.New(rand.NewPCG(0x9e3779b97f4a7c15, uint64(inFlight)))
	at := make([]float64, n)
	order := make([]int, n)
	for i := range order {
		order[i] = i
		at[i] = float64(i) + min(max(rng.NormFloat64(), -4), 4)*float64(inFlight)/5
	}
	slices.SortStableFunc(order, func(a, b int) int { return cmp.Compare(at[a], at[b]) })
	return order
}

func benchJitter(b *testing.B) {
	base := time.Unix(1_700_000_000, 0)
	for _, bk := range exactBackends {
		for _, n := range []int{1000, 10000, 50000} {
			b.Run(fmt.Sprintf("%s/N=%d", bk.name, n), func(b *testing.B) {
				// Send i has slot i % size; those still out span less than 2n.
				size := 4 * n
				order := jitterOrder(size, n)
				addrs := makeBenchAddrs(size)
				entries := make([]*pending, size)
				q := bk.make()
				push := func(i int) {
					slot := i % size
					entries[slot] = &pending{addr: addrs[slot], seq: sequence(i / size), send: base, expiry: base.Add(time.Duration(i) * time.Microsecond)}
					q.tryPush(entries[slot])
				}
				for i := range n {
					push(i)
				}
				b.ReportAllocs()
				i := 0
				for b.Loop() {
					push(n + i)
					if !q.removeEntry(entries[order[i%size]]) {
						b.Fatal("the reply is to a request that is not out")
					}
					q.peek()
					i++
				}
			})
		}
	}
}

func benchMixed(b *testing.B) {
	sizes := []int{100, 1000, 10000, 100000}
	for _, bk := range mixedBackends {
		for _, n := range sizes {
			b.Run(fmt.Sprintf("%s/N=%d", bk.name, n), func(b *testing.B) {
				runMixed(b, bk.make, n)
			})
		}
	}
}

// runMixed drives the mixed churn workload against one tracker at size n.
func runMixed(b *testing.B, newTracker func() expiryTracker, n int) {
	base := time.Unix(1_700_000_000, 0)
	addrs := makeBenchAddrs(n)
	entries := make([]*pending, n)
	q := newTracker()
	// Deterministic per size so every backend sees identical expiry sequences.
	rng := rand.New(rand.NewPCG(0x9e3779b97f4a7c15, uint64(n)))

	// Half of each set is a long-resident "interplanetary" tail that never
	// churns; the rest are near-term and constantly replaced.
	resident := n / 2
	for i := range n {
		entries[i] = &pending{addr: addrs[i], send: base, expiry: base.Add(mixedExpiry(rng, i < resident))}
		q.tryPush(entries[i])
	}

	churn := n - resident
	b.ReportAllocs()
	i := 0
	for b.Loop() {
		idx := resident + i%churn // round-robin the near tail
		old := entries[idx]
		q.removeEntry(old) // reply arrives out of expiry order
		entries[idx] = &pending{addr: addrs[idx], seq: old.seq + 1, send: base, expiry: base.Add(mixedExpiry(rng, false))}
		q.tryPush(entries[idx])
		q.peek() // expirer reads the soonest
		i++
	}
}

// BenchmarkDaryFanout sweeps the d-ary heap fan-out under the mixed workload to
// justify the fan-out chosen for BackendDaryHeap.
func BenchmarkDaryFanout(b *testing.B) {
	for _, d := range []int{2, 4, 8, 16} {
		for _, n := range []int{1000, 100000} {
			b.Run(fmt.Sprintf("d=%d/N=%d", d, n), func(b *testing.B) {
				runMixed(b, func() expiryTracker { return newDaryExpiry(d) }, n)
			})
		}
	}
}

// mixedExpiry returns a heterogeneous expiry offset: resident entries expire far
// in the future (hours), near entries span microseconds to a few seconds.
func mixedExpiry(rng *rand.Rand, resident bool) time.Duration {
	if resident {
		return time.Hour + time.Duration(rng.Int64N(int64(3*time.Hour)))
	}
	return time.Microsecond + time.Duration(rng.Int64N(int64(5*time.Second)))
}

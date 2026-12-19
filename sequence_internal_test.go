package icmpengine

import (
	"slices"
	"sync"
	"testing"
)

// TestSequenceBlocks covers the engine-wide sequence-number reservation that
// keeps a late reply to one Ping from matching a later Ping to the same host.
func TestSequenceBlocks(t *testing.T) {
	tests := []struct {
		description string
		start       uint32 // initial seqNext
		counts      []int  // consecutive reservations
		expected    []sequence
	}{
		{"positive: consecutive pings get disjoint blocks", 0, []int{3, 3}, []sequence{0, 3}},
		{"positive: next block follows previous", 10, []int{5, 1, 2}, []sequence{10, 15, 16}},
		{"boundary: block ending exactly at 65535", 65533, []int{3, 1}, []sequence{65533, 0}},
		{"boundary: block wrapping past 65535", 65534, []int{3, 1}, []sequence{65534, 1}},
		{"boundary: max count 65535", 0, []int{65535, 1}, []sequence{0, 65535}},
		{"corner: count 0 reserves nothing", 7, []int{0, 2}, []sequence{7, 7}},
		{"corner: uint32 counter overflow still wraps mod 65536", 1<<32 - 2, []int{3, 1}, []sequence{65534, 1}},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			var e Engine
			e.seqNext.Store(tc.start)
			got := make([]sequence, 0, len(tc.counts))
			for _, c := range tc.counts {
				got = append(got, e.reserveSeqBlock(c))
			}
			if !slices.Equal(got, tc.expected) {
				t.Errorf("bases = %v, want %v", got, tc.expected)
			}
		})
	}
}

// TestSeqIndex maps wire sequence numbers back to packet indexes.
func TestSeqIndex(t *testing.T) {
	tests := []struct {
		description string
		base, seq   sequence
		expected    int
	}{
		{"positive: first packet", 10, 10, 0},
		{"positive: third packet", 10, 12, 2},
		{"boundary: base 0, seq 65535", 0, 65535, 65535},
		{"corner: wrapped sequence", 65535, 1, 2},
		{"negative: seq before base reads as a large index (not in this ping)", 10, 9, 65535},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			if got := seqIndex(tc.base, tc.seq); got != tc.expected {
				t.Errorf("seqIndex(%d, %d) = %d, want %d", tc.base, tc.seq, got, tc.expected)
			}
		})
	}
}

// TestSequenceBlocksConcurrent checks concurrent Pings never share sequences.
func TestSequenceBlocksConcurrent(t *testing.T) {
	const (
		goroutines = 100
		count      = 10
	)
	var (
		e    Engine
		mu   sync.Mutex
		seen = make(map[sequence]bool)
		wg   sync.WaitGroup
	)
	for range goroutines {
		wg.Go(func() {
			base := e.reserveSeqBlock(count)
			mu.Lock()
			defer mu.Unlock()
			for i := range count {
				s := base + sequence(i)
				if seen[s] {
					t.Errorf("sequence %d handed out twice", s)
				}
				seen[s] = true
			}
		})
	}
	wg.Wait()
	if len(seen) != goroutines*count {
		t.Errorf("distinct sequences = %d, want %d", len(seen), goroutines*count)
	}
}

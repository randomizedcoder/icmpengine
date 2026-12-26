package main

import (
	"math/bits"
	"sync/atomic"
	"time"
)

// Hist is a log-linear histogram of durations: 128 buckets per power of two,
// so a quantile is within 0.8 % of the true value, from 1 ns to the full
// range of time.Duration, in 58 KiB. Add is safe for concurrent use.
type Hist struct {
	counts [histBuckets]atomic.Uint64
	n      atomic.Uint64
}

const (
	histSubBits = 7
	histSub     = 1 << histSubBits
	histBuckets = (64 - histSubBits + 1) * histSub
)

// histIndex is the bucket of v nanoseconds.
func histIndex(v uint64) int {
	if v < histSub {
		return int(v)
	}
	e := bits.Len64(v) - histSubBits - 1 // v >> e is in [128, 256)
	return (e+1)*histSub + int(v>>e)&(histSub-1)
}

// histValue is the middle of bucket i, in nanoseconds.
func histValue(i int) uint64 {
	if i < histSub {
		return uint64(i) //nolint:gosec // i >= 0
	}
	e := i/histSub - 1
	lo := (uint64(histSub) | uint64(i%histSub)) << e //nolint:gosec // e >= 0
	return lo + (uint64(1)<<e)/2
}

// Add records one duration. A negative duration counts as 0.
func (h *Hist) Add(d time.Duration) {
	h.counts[histIndex(uint64(max(d, 0)))].Add(1)
	h.n.Add(1)
}

// N is the number of durations recorded.
func (h *Hist) N() uint64 { return h.n.Load() }

// Merge adds the counts of o to h. Neither may be added to meanwhile.
func (h *Hist) Merge(o *Hist) {
	for i := range o.counts {
		if c := o.counts[i].Load(); c > 0 {
			h.counts[i].Add(c)
		}
	}
	h.n.Add(o.n.Load())
}

// Quantile returns the q-quantile (0 to 1) by nearest rank: the smallest
// recorded value with at least q of the values at or below it. It returns 0
// for an empty histogram.
func (h *Hist) Quantile(q float64) time.Duration {
	n := h.n.Load()
	if n == 0 {
		return 0
	}
	rank := uint64(q*float64(n) + 0.999999999)
	rank = min(max(rank, 1), n)
	var seen uint64
	for i := range h.counts {
		seen += h.counts[i].Load()
		if seen >= rank {
			return time.Duration(histValue(i)) //nolint:gosec // within range
		}
	}
	return time.Duration(histValue(histBuckets - 1)) //nolint:gosec // within range
}

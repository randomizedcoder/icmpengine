package main

import (
	"math"
	"sort"
)

// percentile returns the p-th percentile (0-100) of sorted values, by the
// nearest-rank method. It returns NaN for an empty slice.
func percentile(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return math.NaN()
	}
	if p <= 0 {
		return sorted[0]
	}
	// The small term keeps 99.9 % of 1000 at rank 999: the product is not exact.
	rank := int(math.Ceil(p/100*float64(len(sorted)) - 1e-9))
	if rank < 1 {
		rank = 1
	}
	if rank > len(sorted) {
		rank = len(sorted)
	}
	return sorted[rank-1]
}

// median sorts a copy of v and returns its 50th percentile.
func median(v []float64) float64 {
	c := append([]float64(nil), v...)
	sort.Float64s(c)
	return percentile(c, 50)
}

// noData stands for "no samples" in summaries, where NaN cannot be written
// as JSON.
const noData = -1

// pctOrNone is percentile, with noData for an empty slice.
func pctOrNone(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return noData
	}
	return percentile(sorted, p)
}

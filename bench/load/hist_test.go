package main

import (
	"math"
	"sync"
	"testing"
	"time"
)

func TestHistogram(t *testing.T) {
	us := time.Microsecond
	tests := []struct {
		description string
		add         []time.Duration
		parallel    bool
		quantiles   map[float64]time.Duration // q -> expected, within 1 %
		expectedN   uint64
	}{
		{
			description: "positive: 1..100000 us, quantiles by nearest rank",
			add: func() []time.Duration {
				v := make([]time.Duration, 0, 100000)
				for i := 1; i <= 100000; i++ {
					v = append(v, time.Duration(i)*us)
				}
				return v
			}(),
			quantiles: map[float64]time.Duration{0.5: 50000 * us, 0.99: 99000 * us, 0.999: 99900 * us, 1: 100000 * us},
			expectedN: 100000,
		},
		{
			description: "positive: concurrent adds lose nothing",
			add: func() []time.Duration {
				v := make([]time.Duration, 8000)
				for i := range v {
					v[i] = 150 * us
				}
				return v
			}(),
			parallel:  true,
			quantiles: map[float64]time.Duration{0.5: 150 * us},
			expectedN: 8000,
		},
		{description: "boundary: empty gives 0", quantiles: map[float64]time.Duration{0.5: 0, 0.99: 0}, expectedN: 0},
		{
			description: "boundary: one sample is every quantile",
			add:         []time.Duration{1234 * us},
			quantiles:   map[float64]time.Duration{0: 1234 * us, 0.5: 1234 * us, 1: 1234 * us},
			expectedN:   1,
		},
		{
			description: "corner: 1 us and 1 hour in one histogram",
			add:         []time.Duration{us, time.Hour},
			quantiles:   map[float64]time.Duration{0.5: us, 1: time.Hour},
			expectedN:   2,
		},
		{
			description: "corner: values below 128 ns are exact",
			add:         []time.Duration{0, 1, 127},
			quantiles:   map[float64]time.Duration{0.34: 1, 1: 127},
			expectedN:   3,
		},
		{
			description: "negative: a negative duration counts as 0",
			add:         []time.Duration{-5 * us},
			quantiles:   map[float64]time.Duration{1: 0},
			expectedN:   1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			var h Hist
			if tt.parallel {
				var wg sync.WaitGroup
				for w := range 8 {
					wg.Go(func() {
						for i := w; i < len(tt.add); i += 8 {
							h.Add(tt.add[i])
						}
					})
				}
				wg.Wait()
			} else {
				for _, d := range tt.add {
					h.Add(d)
				}
			}
			if h.N() != tt.expectedN {
				t.Errorf("N = %d, expected %d", h.N(), tt.expectedN)
			}
			for q, want := range tt.quantiles {
				got := h.Quantile(q)
				if math.Abs(float64(got-want)) > 0.01*float64(want) {
					t.Errorf("q%g = %s, expected %s within 1 %%", q, got, want)
				}
			}
		})
	}
}

func TestHistMerge(t *testing.T) {
	tests := []struct {
		description string
		a, b        []time.Duration
		expectedN   uint64
		expectedMax time.Duration
	}{
		{description: "positive: two halves", a: []time.Duration{time.Millisecond}, b: []time.Duration{2 * time.Millisecond}, expectedN: 2, expectedMax: 2 * time.Millisecond},
		{description: "boundary: merge of an empty histogram", a: []time.Duration{time.Millisecond}, expectedN: 1, expectedMax: time.Millisecond},
		{description: "corner: merge into an empty histogram", b: []time.Duration{3 * time.Second}, expectedN: 1, expectedMax: 3 * time.Second},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			var a, b Hist
			for _, d := range tt.a {
				a.Add(d)
			}
			for _, d := range tt.b {
				b.Add(d)
			}
			a.Merge(&b)
			if a.N() != tt.expectedN {
				t.Errorf("N = %d, expected %d", a.N(), tt.expectedN)
			}
			if got := a.Quantile(1); math.Abs(float64(got-tt.expectedMax)) > 0.01*float64(tt.expectedMax) {
				t.Errorf("max %s, expected %s", got, tt.expectedMax)
			}
		})
	}
}

// TestHistIndex checks that every value lands in a bucket whose middle is
// within 0.8 % of it, across the whole range.
func TestHistIndex(t *testing.T) {
	tests := []struct {
		description string
		v           uint64
	}{
		{description: "boundary: 0", v: 0},
		{description: "boundary: last exact value", v: 127},
		{description: "boundary: first log bucket", v: 128},
		{description: "positive: 150 us", v: 150000},
		{description: "positive: 200 ms", v: 200_000_000},
		{description: "corner: power of two minus one", v: 1<<40 - 1},
		{description: "corner: largest duration", v: math.MaxInt64},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			i := histIndex(tt.v)
			if i < 0 || i >= histBuckets {
				t.Fatalf("index %d outside 0..%d", i, histBuckets)
			}
			mid := histValue(i)
			if diff := math.Abs(float64(mid) - float64(tt.v)); diff > 0.008*float64(tt.v)+0.5 {
				t.Errorf("value %d in bucket %d with middle %d", tt.v, i, mid)
			}
		})
	}
}

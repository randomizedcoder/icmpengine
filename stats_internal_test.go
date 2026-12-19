package icmpengine

import (
	"math"
	"slices"
	"testing"
	"time"
)

// lost marks a packet that timed out in an outcome sequence.
const lost = time.Duration(-1)

// TestResultStats feeds a sequence of per-packet outcomes through
// recordSuccess/recordFailure and finishResult and checks the derived stats.
func TestResultStats(t *testing.T) {
	type want struct {
		rtts       []time.Duration
		successes  int
		failures   int
		count      int
		outOfOrder int
		min, max   time.Duration
		mean       time.Duration
		stdDev     time.Duration
		variance   time.Duration
	}
	tests := []struct {
		description string
		outcomes    []time.Duration // lost = timeout
		outOfOrder  []bool          // optional, aligned with outcomes
		sort        bool
		expected    want
	}{
		{
			description: "positive: three sub-second RTTs give non-zero variance (reported bug)",
			outcomes:    []time.Duration{10 * time.Millisecond, 50 * time.Millisecond, 200 * time.Millisecond},
			expected: want{
				rtts:      []time.Duration{10 * time.Millisecond, 50 * time.Millisecond, 200 * time.Millisecond},
				successes: 3, count: 3,
				min: 10 * time.Millisecond, max: 200 * time.Millisecond,
				mean:     86666667 * time.Nanosecond,
				stdDev:   81785628 * time.Nanosecond,
				variance: 6688889 * time.Nanosecond,
			},
		},
		{
			description: "positive: multi-second RTTs",
			outcomes:    []time.Duration{time.Second, 3 * time.Second},
			expected: want{
				rtts:      []time.Duration{time.Second, 3 * time.Second},
				successes: 2, count: 2,
				min: time.Second, max: 3 * time.Second,
				mean: 2 * time.Second, stdDev: time.Second, variance: time.Second,
			},
		},
		{
			description: "positive: lost packets are excluded from RTTs",
			outcomes:    []time.Duration{10 * time.Millisecond, lost, 30 * time.Millisecond},
			expected: want{
				rtts:      []time.Duration{10 * time.Millisecond, 30 * time.Millisecond},
				successes: 2, failures: 1, count: 3,
				min: 10 * time.Millisecond, max: 30 * time.Millisecond,
				mean: 20 * time.Millisecond, stdDev: 10 * time.Millisecond, variance: 100 * time.Microsecond,
			},
		},
		{
			description: "positive: SortRTTs with loss has no leading zero",
			outcomes:    []time.Duration{30 * time.Millisecond, lost, 10 * time.Millisecond},
			sort:        true,
			expected: want{
				rtts:      []time.Duration{10 * time.Millisecond, 30 * time.Millisecond},
				successes: 2, failures: 1, count: 3,
				min: 10 * time.Millisecond, max: 30 * time.Millisecond,
				mean: 20 * time.Millisecond, stdDev: 10 * time.Millisecond, variance: 100 * time.Microsecond,
			},
		},
		{
			description: "boundary: single sample has zero spread",
			outcomes:    []time.Duration{42 * time.Millisecond},
			expected: want{
				rtts:      []time.Duration{42 * time.Millisecond},
				successes: 1, count: 1,
				min: 42 * time.Millisecond, max: 42 * time.Millisecond, mean: 42 * time.Millisecond,
			},
		},
		{
			description: "boundary: zero successes leaves stats at zero",
			outcomes:    []time.Duration{lost, lost, lost},
			expected:    want{rtts: []time.Duration{}, failures: 3, count: 3},
		},
		{
			description: "boundary: count 0",
			outcomes:    nil,
			expected:    want{rtts: []time.Duration{}},
		},
		{
			description: "corner: identical samples have zero spread",
			outcomes:    []time.Duration{5 * time.Millisecond, 5 * time.Millisecond, 5 * time.Millisecond, 5 * time.Millisecond},
			expected: want{
				rtts:      []time.Duration{5 * time.Millisecond, 5 * time.Millisecond, 5 * time.Millisecond, 5 * time.Millisecond},
				successes: 4, count: 4,
				min: 5 * time.Millisecond, max: 5 * time.Millisecond, mean: 5 * time.Millisecond,
			},
		},
		{
			description: "corner: microsecond jitter keeps StdDev, Variance underflows to 0",
			outcomes:    []time.Duration{time.Microsecond, 3 * time.Microsecond},
			expected: want{
				rtts:      []time.Duration{time.Microsecond, 3 * time.Microsecond},
				successes: 2, count: 2,
				min: time.Microsecond, max: 3 * time.Microsecond,
				mean: 2 * time.Microsecond, stdDev: time.Microsecond, variance: 0,
			},
		},
		{
			description: "corner: a real zero RTT is a success, not a loss",
			outcomes:    []time.Duration{0, 10 * time.Millisecond},
			expected: want{
				rtts:      []time.Duration{0, 10 * time.Millisecond},
				successes: 2, count: 2,
				min: 0, max: 10 * time.Millisecond,
				mean: 5 * time.Millisecond, stdDev: 5 * time.Millisecond, variance: 25 * time.Microsecond,
			},
		},
		{
			description: "corner: out-of-order reply is counted",
			outcomes:    []time.Duration{time.Millisecond, time.Millisecond},
			outOfOrder:  []bool{false, true},
			expected: want{
				rtts:      []time.Duration{time.Millisecond, time.Millisecond},
				successes: 2, count: 2, outOfOrder: 1,
				min: time.Millisecond, max: time.Millisecond, mean: time.Millisecond,
			},
		},
		{
			description: "negative: huge spread does not overflow or go NaN",
			outcomes:    []time.Duration{time.Nanosecond, time.Hour},
			expected: want{
				rtts:      []time.Duration{time.Nanosecond, time.Hour},
				successes: 2, count: 2,
				min: time.Nanosecond, max: time.Hour,
				mean:     30*time.Minute + time.Nanosecond, // (1ns+1h)/2 rounds half away from zero
				stdDev:   30 * time.Minute,
				variance: 900 * time.Hour, // (1800s)² = 3.24e6 s², scaled by time.Second
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			r := Result{RTTs: make([]time.Duration, 0, len(tc.outcomes))}
			var st rttStats
			for i, o := range tc.outcomes {
				if o == lost {
					recordFailure(&r, nil, i)
					continue
				}
				ooo := tc.outOfOrder != nil && tc.outOfOrder[i]
				recordSuccess(&r, &st, o, -1, ooo)
			}
			r = finishResult(r, st, pingConfig{sortRTTs: tc.sort}, time.Now())

			e := tc.expected
			if r.RTTs == nil || !slices.Equal(r.RTTs, e.rtts) {
				t.Errorf("RTTs = %v, want %v", r.RTTs, e.rtts)
			}
			if r.Successes != e.successes || r.Failures != e.failures || r.Count != e.count || r.OutOfOrder != e.outOfOrder {
				t.Errorf("succ/fail/count/ooo = %d/%d/%d/%d, want %d/%d/%d/%d",
					r.Successes, r.Failures, r.Count, r.OutOfOrder, e.successes, e.failures, e.count, e.outOfOrder)
			}
			if r.Min != e.min || r.Max != e.max {
				t.Errorf("min/max = %s/%s, want %s/%s", r.Min, r.Max, e.min, e.max)
			}
			for _, c := range []struct {
				name      string
				got, want time.Duration
			}{
				{"Mean", r.Mean, e.mean},
				{"StdDev", r.StdDev, e.stdDev},
				{"Variance", r.Variance, e.variance},
			} {
				// ±1ns, or 1e-9 relative for very large values (float64 precision).
				tol := max(1, math.Abs(float64(c.want))*1e-9)
				if c.got < 0 || math.Abs(float64(c.got-c.want)) > tol {
					t.Errorf("%s = %s (%d ns), want %s (±%.0fns)", c.name, c.got, int64(c.got), c.want, tol)
				}
			}
		})
	}
}

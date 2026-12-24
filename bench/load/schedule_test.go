package main

import (
	"testing"
	"time"
)

func TestSchedule(t *testing.T) {
	ms := time.Millisecond
	tests := []struct {
		description     string
		n               int
		interval        time.Duration
		expectedErr     bool
		expectedRate    float64
		expectedOffsets []time.Duration // of targets 0..len-1, when set
		checkSpread     bool            // offsets non-decreasing and below the interval
	}{
		{description: "positive: 10k targets every 100 ms offer 100k a second", n: 10000, interval: 100 * ms, expectedRate: 100000, checkSpread: true},
		{description: "positive: starts spread evenly over the interval", n: 4, interval: 100 * ms, expectedRate: 40,
			expectedOffsets: []time.Duration{0, 25 * ms, 50 * ms, 75 * ms}},
		{description: "boundary: interval 0 is a closed loop, all start at once", n: 3, interval: 0, expectedRate: 0,
			expectedOffsets: []time.Duration{0, 0, 0}},
		{description: "boundary: one target starts at once", n: 1, interval: time.Second, expectedRate: 1, expectedOffsets: []time.Duration{0}},
		{description: "negative: negative interval", n: 10, interval: -ms, expectedErr: true},
		{description: "negative: no targets", n: 0, interval: ms, expectedErr: true},
		{description: "corner: more targets than nanoseconds in the interval", n: 1000, interval: 100 * time.Nanosecond, expectedRate: 1e10, checkSpread: true},
		{description: "corner: 65536 targets over 39 hours do not overflow", n: 65536, interval: 39 * time.Hour, expectedRate: 65536 / (39 * 3600.0), checkSpread: true},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			err := validateSchedule(tt.n, tt.interval)
			if (err != nil) != tt.expectedErr {
				t.Fatalf("error = %v, expected error %t", err, tt.expectedErr)
			}
			if tt.expectedErr {
				return
			}
			if got := offeredRate(tt.n, tt.interval); got < tt.expectedRate*0.999999 || got > tt.expectedRate*1.000001 {
				t.Errorf("rate %g, expected %g", got, tt.expectedRate)
			}
			for i, want := range tt.expectedOffsets {
				if got := startOffset(i, tt.n, tt.interval); got != want {
					t.Errorf("offset of target %d = %s, expected %s", i, got, want)
				}
			}
			if tt.checkSpread {
				prev := time.Duration(-1)
				for i := range tt.n {
					o := startOffset(i, tt.n, tt.interval)
					if o < prev || o < 0 || o >= tt.interval {
						t.Fatalf("offset of target %d = %s after %s, interval %s", i, o, prev, tt.interval)
					}
					prev = o
				}
			}
		})
	}
}

package main

import (
	"slices"
	"testing"
	"time"
)

func TestNextPing(t *testing.T) {
	begin := time.Unix(1000, 0)
	tests := []struct {
		description string
		count       int
		interval    time.Duration
		expected    time.Duration // after begin
	}{
		{description: "positive: 4 requests every 500 ms take 2 s, not 1.5 s and an RTT", count: 4, interval: 500 * time.Millisecond, expected: 2 * time.Second},
		{description: "boundary: a Ping of one request", count: 1, interval: 500 * time.Millisecond, expected: 500 * time.Millisecond},
		{description: "boundary: closed loop, due at once", count: 100, interval: 0, expected: 0},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			if got := nextPing(begin, tt.count, tt.interval).Sub(begin); got != tt.expected {
				t.Errorf("due after %s, expected %s", got, tt.expected)
			}
		})
	}
}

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

func TestActiveSpans(t *testing.T) {
	const sec = time.Second
	burst := []span{{30 * sec, 60 * sec}}
	tests := []struct {
		description     string
		i, n, pct       int
		period, measure time.Duration
		expected        []span // nil: all the time
	}{
		{"positive: one of the 10 %", 5, 100, 10, 0, 90 * sec, nil},
		{"positive: one of the others: the middle third", 50, 100, 10, 0, 90 * sec, burst},
		{"positive: S2, every other 10 s of 90", 50, 100, 10, 10 * sec, 90 * sec, []span{{10 * sec, 20 * sec}, {30 * sec, 40 * sec}, {50 * sec, 60 * sec}, {70 * sec, 80 * sec}}},
		{"positive: S2, one of the 10 %", 5, 100, 10, 10 * sec, 90 * sec, nil},
		{"negative: no burst", 99, 100, 0, 0, 90 * sec, nil},
		{"boundary: the last of the 10 %", 9, 100, 10, 0, 90 * sec, nil},
		{"boundary: the first of the others", 10, 100, 10, 0, 90 * sec, burst},
		{"boundary: 100 %", 99, 100, 100, 0, 90 * sec, nil},
		{"boundary: 1 target", 0, 1, 10, 0, 90 * sec, nil},
		{"boundary: the period is the whole time: never", 50, 100, 10, 90 * sec, 90 * sec, []span{}},
		{"corner: the last burst is cut at the end", 50, 100, 10, 20 * sec, 70 * sec, []span{{20 * sec, 40 * sec}, {60 * sec, 70 * sec}}},
		{"corner: 10 % of 5 targets is still one", 0, 5, 10, 0, 90 * sec, nil},
		{"corner: and no more than one", 1, 5, 10, 0, 90 * sec, burst},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			got := activeSpans(tt.i, tt.n, tt.pct, tt.period, tt.measure)
			if !slices.Equal(got, tt.expected) || (got == nil) != (tt.expected == nil) {
				t.Errorf("%+v, expected %+v", got, tt.expected)
			}
		})
	}
}

func TestValidateBurst(t *testing.T) {
	tests := []struct {
		description string
		pct         int
		period      time.Duration
		expected    bool // accepted
	}{
		{"positive: 10 %", 10, 0, true},
		{"positive: 10 %, every other 10 s", 10, 10 * time.Second, true},
		{"boundary: 0, no burst", 0, 0, true},
		{"boundary: 100 %", 100, 0, true},
		{"negative: -1", -1, 0, false},
		{"negative: 101", 101, 0, false},
		{"negative: a negative period", 10, -1, false},
		{"negative: a period without a burst", 0, 10 * time.Second, false},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			if err := validateBurst(tt.pct, tt.period); (err == nil) != tt.expected {
				t.Errorf("%v, expected success %t", err, tt.expected)
			}
		})
	}
}

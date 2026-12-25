package main

import (
	"slices"
	"strings"
	"testing"
	"time"
)

func TestParseTimeouts(t *testing.T) {
	const ms = time.Millisecond
	tests := []struct {
		description string
		in          string
		expected    []time.Duration // nil for an error
		expectedErr string
	}{
		{description: "positive: three timeouts", in: "500ms,1s,2s", expected: []time.Duration{500 * ms, 1000 * ms, 2000 * ms}},
		{description: "boundary: one value is the same as -timeout", in: "1s", expected: []time.Duration{1000 * ms}},
		{description: "negative: an empty item", in: "1s,,2s", expectedErr: "invalid duration"},
		{description: "negative: zero", in: "0s", expectedErr: "not above 0"},
		{description: "negative: below zero", in: "1s,-1s", expectedErr: "not above 0"},
		{description: "negative: not a duration, named in the error", in: "1s,fast", expectedErr: `"fast"`},
		{description: "corner: the same value twice doubles its share", in: "1s,1s,2s", expected: []time.Duration{1000 * ms, 1000 * ms, 2000 * ms}},
		{description: "corner: spaces around the items", in: "1s, 2s", expected: []time.Duration{1000 * ms, 2000 * ms}},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			got, err := parseTimeouts(tt.in)
			if !slices.Equal(got, tt.expected) || (err == nil) != (tt.expected != nil) {
				t.Fatalf("got %v, %v; expected %v", got, err, tt.expected)
			}
			if err != nil && !strings.Contains(err.Error(), tt.expectedErr) {
				t.Errorf("error %q, expected it to contain %q", err, tt.expectedErr)
			}
		})
	}
}

// choices are the first n choices for a target out of k timeouts.
func choices(target, k, n int) []int {
	c := newTimeoutChoice(target, k)
	out := make([]int, n)
	for i := range out {
		out[i] = c.next()
	}
	return out
}

func TestTimeoutChoice(t *testing.T) {
	firsts := make([]int, 10000)
	for i := range firsts {
		firsts[i] = choices(i, 5, 1)[0]
	}
	shares := []struct {
		description string
		got         []int
		k           int
		min, max    int // expected count of each choice
	}{
		{description: "positive: 5 timeouts, 10,000 Pings to one target", got: choices(7, 5, 10000), k: 5, min: 1700, max: 2300},
		{description: "positive: the first Ping to each of 10,000 targets", got: firsts, k: 5, min: 1700, max: 2300},
		{description: "boundary: one timeout is always that one", got: choices(7, 1, 100), k: 1, min: 100, max: 100},
	}
	for _, tt := range shares {
		t.Run(tt.description, func(t *testing.T) {
			count := make([]int, tt.k)
			for _, c := range tt.got {
				count[c]++
			}
			if slices.Min(count) < tt.min || slices.Max(count) > tt.max {
				t.Errorf("choices %v, expected each %d to %d times", count, tt.min, tt.max)
			}
		})
	}
	same := []struct {
		description string
		a, b        int // targets
		expected    bool
	}{
		{description: "positive: the same target twice gets the same sequence", a: 7, b: 7, expected: true},
		{description: "corner: two targets get different sequences", a: 7, b: 8, expected: false},
	}
	for _, tt := range same {
		t.Run(tt.description, func(t *testing.T) {
			if got := slices.Equal(choices(tt.a, 5, 100), choices(tt.b, 5, 100)); got != tt.expected {
				t.Errorf("equal = %t, expected %t", got, tt.expected)
			}
		})
	}
}

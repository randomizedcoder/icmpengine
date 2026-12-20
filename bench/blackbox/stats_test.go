package main

import (
	"math"
	"strings"
	"testing"
)

func TestPercentile(t *testing.T) {
	tests := []struct {
		description string
		sorted      []float64
		p           float64
		expected    float64
	}{
		{description: "positive: median of five", sorted: []float64{1, 2, 3, 4, 5}, p: 50, expected: 3},
		{description: "positive: p99 of 100 values", sorted: seq(100), p: 99, expected: 99},
		{description: "positive: p99.9 of 1000 values", sorted: seq(1000), p: 99.9, expected: 999},
		{description: "boundary: p0 is the smallest", sorted: []float64{4, 8}, p: 0, expected: 4},
		{description: "boundary: p100 is the largest", sorted: []float64{4, 8}, p: 100, expected: 8},
		{description: "boundary: one value", sorted: []float64{7}, p: 99.9, expected: 7},
		{description: "negative: empty gives NaN", sorted: nil, p: 50, expected: math.NaN()},
		{description: "corner: p99.9 of a small set is the largest", sorted: []float64{1, 2, 3}, p: 99.9, expected: 3},
		{description: "corner: p above 100 is the largest", sorted: []float64{1, 2, 3}, p: 150, expected: 3},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			got := percentile(tt.sorted, tt.p)
			if got != tt.expected && !(math.IsNaN(got) && math.IsNaN(tt.expected)) {
				t.Errorf("got %g, expected %g", got, tt.expected)
			}
		})
	}
}

func seq(n int) []float64 {
	out := make([]float64, n)
	for i := range out {
		out[i] = float64(i + 1)
	}
	return out
}

func TestPctOrNoneAndMedian(t *testing.T) {
	tests := []struct {
		description string
		got         float64
		expected    float64
	}{
		{description: "positive: pctOrNone with data", got: pctOrNone([]float64{1, 2, 3}, 50), expected: 2},
		{description: "negative: pctOrNone without data", got: pctOrNone(nil, 50), expected: noData},
		{description: "positive: median of unsorted input", got: median([]float64{9, 1, 5}), expected: 5},
		{description: "boundary: median of two is the lower", got: median([]float64{4, 2}), expected: 2},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			if tt.got != tt.expected {
				t.Errorf("got %g, expected %g", tt.got, tt.expected)
			}
		})
	}
}

func TestParseProm(t *testing.T) {
	want := map[string]bool{"probe_success": true, `probe_icmp_duration_seconds{phase="rtt"}`: true}
	tests := []struct {
		description string
		input       string
		expected    map[string]float64
	}{
		{
			description: "positive: wanted metrics among others",
			input: "# HELP probe_success x\n# TYPE probe_success gauge\nprobe_success 1\n" +
				"probe_icmp_duration_seconds{phase=\"resolve\"} 2e-05\nprobe_icmp_duration_seconds{phase=\"rtt\"} 0.00021\n",
			expected: map[string]float64{"probe_success": 1, `probe_icmp_duration_seconds{phase="rtt"}`: 0.00021},
		},
		{description: "positive: failed probe", input: "probe_success 0\n", expected: map[string]float64{"probe_success": 0}},
		{description: "negative: metric absent", input: "probe_duration_seconds 0.5\n", expected: map[string]float64{}},
		{description: "negative: value does not parse", input: "probe_success yes\n", expected: map[string]float64{}},
		{description: "negative: line without a value", input: "probe_success\n", expected: map[string]float64{}},
		{description: "boundary: empty input", input: "", expected: map[string]float64{}},
		{description: "boundary: no final newline", input: "probe_success 1", expected: map[string]float64{"probe_success": 1}},
		{description: "corner: a longer name with the same start is not matched", input: "probe_success_total 5\n", expected: map[string]float64{}},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			got := parseProm(strings.NewReader(tt.input), want)
			if len(got) != len(tt.expected) {
				t.Fatalf("got %v, expected %v", got, tt.expected)
			}
			for k, v := range tt.expected {
				if got[k] != v {
					t.Errorf("%s = %g, expected %g", k, got[k], v)
				}
			}
		})
	}
}

func TestParsePromNaN(t *testing.T) {
	got := parseProm(strings.NewReader("probe_success NaN\n"), map[string]bool{"probe_success": true})
	if v, ok := got["probe_success"]; !ok || !math.IsNaN(v) {
		t.Errorf("got %v, expected NaN to be kept as a value", got)
	}
}

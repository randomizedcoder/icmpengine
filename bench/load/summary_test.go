package main

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

// TestReadDelaySummary checks the read delays a run reports: the growth of
// the engine's histogram over the measured time, as bucket upper bounds.
func TestReadDelaySummary(t *testing.T) {
	bounds := []time.Duration{time.Microsecond, 2 * time.Microsecond, 4 * time.Microsecond}
	type want struct {
		isNil              bool
		n, over            uint64
		p50, p99, maxBound float64
	}
	tests := []struct {
		description   string
		bounds        []time.Duration
		before, after []uint64
		expected      want
	}{
		{"positive: the growth between snapshots", bounds, []uint64{5, 0, 0, 0}, []uint64{95, 10, 0, 0}, want{n: 100, p50: 1, p99: 2, maxBound: 2}},
		{"positive: no warm-up snapshot takes the end as is", bounds, nil, []uint64{0, 0, 10, 0}, want{n: 10, p50: 4, p99: 4, maxBound: 4}},
		{"boundary: nothing counted", bounds, []uint64{3, 0, 0, 0}, []uint64{3, 0, 0, 0}, want{}},
		{"boundary: p99 on the edge of a bucket", bounds, nil, []uint64{99, 1, 0, 0}, want{n: 100, p50: 1, p99: 1, maxBound: 2}},
		{"corner: delays past the last bound count as it", bounds, nil, []uint64{0, 0, 0, 4}, want{n: 4, over: 4, p50: 4, p99: 4, maxBound: 4}},
		{"negative: engine without a histogram", nil, nil, nil, want{isNil: true}},
		{"negative: counts do not fit the bounds", bounds, nil, []uint64{1, 2}, want{isNil: true}},
		{"negative: snapshots of different sizes", bounds, []uint64{1}, []uint64{1, 0, 0, 0}, want{isNil: true}},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			rd := delaySummary(tc.bounds, tc.before, tc.after)
			if (rd == nil) != tc.expected.isNil {
				t.Fatalf("got %+v, expected nil %t", rd, tc.expected.isNil)
			}
			if rd == nil {
				return
			}
			got := want{n: rd.N, over: rd.Over, p50: rd.P50US, p99: rd.P99US, maxBound: rd.MaxUS}
			if got != tc.expected {
				t.Errorf("got %+v, expected %+v", got, tc.expected)
			}
		})
	}
}

// TestWriteDelayHist checks a /metrics delay histogram: cumulative
// buckets, +Inf and the count, and nothing for counts that do not fit.
func TestWriteDelayHist(t *testing.T) {
	bounds := []time.Duration{time.Microsecond, 2 * time.Microsecond}
	tests := []struct {
		description string
		counts      []uint64
		expected    []string // lines, in order; nil for no output
	}{
		{"positive: cumulative buckets", []uint64{1, 2, 3}, []string{
			`ieload_read_delay_seconds_bucket{le="1e-06"} 1`,
			`ieload_read_delay_seconds_bucket{le="2e-06"} 3`,
			`ieload_read_delay_seconds_bucket{le="+Inf"} 6`,
			`ieload_read_delay_seconds_count 6`,
			`ieload_read_delay_seconds_sum 0`,
		}},
		{"boundary: all zero", []uint64{0, 0, 0}, []string{
			`ieload_read_delay_seconds_bucket{le="1e-06"} 0`,
			`ieload_read_delay_seconds_bucket{le="2e-06"} 0`,
			`ieload_read_delay_seconds_bucket{le="+Inf"} 0`,
			`ieload_read_delay_seconds_count 0`,
			`ieload_read_delay_seconds_sum 0`,
		}},
		{"negative: counts that do not fit the bounds", []uint64{1}, nil},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			var b bytes.Buffer
			writeDelayHist(&b, "ieload_read_delay_seconds", bounds, tc.counts)
			var got []string
			if b.Len() > 0 {
				got = strings.Split(strings.TrimSuffix(b.String(), "\n"), "\n")
			}
			if strings.Join(got, "\n") != strings.Join(tc.expected, "\n") {
				t.Errorf("got\n%s\nexpected\n%s", strings.Join(got, "\n"), strings.Join(tc.expected, "\n"))
			}
		})
	}
}

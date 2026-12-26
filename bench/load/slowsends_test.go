package main

import (
	"math"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestParseSlowLooks(t *testing.T) {
	const good = `time=1970-01-01T00:01:40.250Z level=DEBUG msg="slow sends, sockets per family" sockets=1 look=7 ms5=9 ms10=4 ms20=1 ms40=0`
	tests := []struct {
		description string
		log         string
		expected    []slowLook // nil and fails: an error
		fails       bool
	}{
		{"positive: one look", good, []slowLook{{0.25, 7, 1, map[int]int{5: 9, 10: 4, 20: 1, 40: 0}}}, false},
		{"positive: a zone", strings.Replace(good, "00:01:40.250Z", "01:01:40.250+01:00", 1), []slowLook{{0.25, 7, 1, map[int]int{5: 9, 10: 4, 20: 1, 40: 0}}}, false},
		{"negative: a change of the number", `time=x msg="sockets per family changed" from=1 to=2`, nil, false},
		{"negative: a count is missing", strings.Replace(good, " ms20=1", "", 1), nil, true},
		{"negative: a bad time", strings.Replace(good, "1970", "x", 1), nil, true},
		{"boundary: an empty log", "", nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			got, err := parseSlowLooks(strings.NewReader(tt.log), 100)
			if (err != nil) != tt.fails || !reflect.DeepEqual(got, tt.expected) {
				t.Errorf("%v, err %v; expected %v, an error: %t", got, err, tt.expected, tt.fails)
			}
		})
	}
}

func TestAlarms(t *testing.T) {
	// looks makes one look for each number, 10 ms apart, with a send of over 10 ms.
	looks := func(sockets int, numbers ...int) (out []slowLook) {
		for _, n := range numbers {
			out = append(out, slowLook{float64(n) / 100, n, sockets, map[int]int{5: 2, 10: 1}})
		}
		return out
	}
	tests := []struct {
		description string
		looks       []slowLook
		limit       int
		inARow      int
		expected    []float64
	}{
		{"positive: 2 in a row", looks(1, 5, 6), 10, 2, []float64{0.06}},
		{"positive: twice", looks(1, 5, 6, 20, 21), 10, 2, []float64{0.06, 0.21}},
		{"negative: not in a row", looks(1, 5, 7, 9), 10, 2, nil},
		{"negative: not slow enough", looks(1, 5, 6), 20, 2, nil},
		{"negative: all sockets in use", looks(4, 5, 6), 10, 2, nil},
		{"boundary: one look too few", looks(1, 5, 6), 10, 3, nil},
		{"boundary: the very first looks", looks(1, 0, 1), 10, 2, []float64{0.01}},
		{"boundary: no looks", nil, 10, 2, nil},
		{"corner: a long row is one alarm", looks(1, 5, 6, 7, 8, 9), 10, 2, []float64{0.06}},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			if got := alarms(tt.looks, tt.limit, tt.inARow, 4); !reflect.DeepEqual(got, tt.expected) {
				t.Errorf("%v, expected %v", got, tt.expected)
			}
		})
	}
}

func TestJudgeSlow(t *testing.T) {
	bursts := []span{{0, 60 * time.Second}, {120 * time.Second, 180 * time.Second}}
	tests := []struct {
		description string
		at          []float64
		bursts      []span
		expected    slowResult
	}{
		{"positive: both seen, the later one counts", []float64{0.05, 120.08}, bursts, slowResult{0.08, 0}},
		{"positive: a false alarm", []float64{0.05, 90, 120.05}, bursts, slowResult{0.05, 1}},
		{"negative: one burst not seen", []float64{0.05}, bursts, slowResult{math.Inf(1), 0}},
		{"negative: no alarm in a steady load", nil, nil, slowResult{0, 0}},
		{"boundary: within the grace, and at its end", []float64{0, 60.5, 61, 120}, bursts, slowResult{0, 1}},
		{"boundary: at the start and the end of the measured time", []float64{0, 240}, nil, slowResult{0, 1}},
		{"corner: the warm-up does not count", []float64{-1}, nil, slowResult{0, 0}},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			got := judgeSlow(tt.at, tt.bursts, 240)
			if math.Abs(got.seen-tt.expected.seen) > 1e-9 || got.wrong != tt.expected.wrong {
				t.Errorf("%+v, expected %+v", got, tt.expected)
			}
		})
	}
}

func TestBurstsOf(t *testing.T) {
	const s = time.Second
	tests := []struct {
		description string
		params      map[string]string
		expected    []span
		fails       bool
	}{
		{"positive: S3", map[string]string{"SPECIAL": "cycles", "MEASURE_S": "240", "BURST_ON_S": "60", "BURST_OFF_S": "60"}, []span{{0, 60 * s}, {120 * s, 180 * s}}, false},
		{"positive: S1", map[string]string{"SPECIAL": "burst", "MEASURE_S": "90"}, []span{{30 * s, 60 * s}}, false},
		{"negative: a steady row", map[string]string{"SPECIAL": "", "MEASURE_S": "60"}, nil, false},
		{"negative: S2", map[string]string{"SPECIAL": "burst-fast", "MEASURE_S": "90"}, nil, true},
		{"negative: no measured time", map[string]string{"SPECIAL": ""}, nil, true},
		{"corner: S3 without its settings", map[string]string{"SPECIAL": "cycles", "MEASURE_S": "240"}, nil, true},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			got, _, err := burstsOf(tt.params)
			if (err != nil) != tt.fails || !reflect.DeepEqual(got, tt.expected) {
				t.Errorf("%v, err %v; expected %v, an error: %t", got, err, tt.expected, tt.fails)
			}
		})
	}
}

package main

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestFindTries(t *testing.T) {
	// The measured time is 100 s, the buffer 100 bytes, and drops up to 10 s after a try
	// count with it.
	type sample = rxqSample
	tests := []struct {
		description string
		steps       []socketStep
		samples     []sample
		expected    []try
		other       float64
	}{
		{"positive: drops during a try, soon after, and later", []socketStep{{-9, 2}, {20, 1}, {25, 2}},
			[]sample{{19, 10, 0}, {21, 90, 3}, {26, 20, 5}, {60, 20, 9}}, []try{{2, 1, 20, 25, 0.9, 3, 2}}, 4},
		{"positive: two tries", []socketStep{{-9, 2}, {20, 1}, {21, 2}, {80, 1}, {81, 2}},
			[]sample{{19, 0, 0}, {20.5, 30, 1}, {80.5, 40, 3}}, []try{{2, 1, 20, 21, 0.3, 1, 0}, {2, 1, 80, 81, 0.4, 2, 0}}, 0},
		{"negative: no try, all drops are other", []socketStep{{-9, 2}, {5, 4}}, []sample{{1, 0, 0}, {50, 0, 7}}, nil, 7},
		{"negative: drops in the warm-up", []socketStep{{-9, 2}, {20, 1}}, []sample{{-5, 0, 0}, {-1, 0, 7}, {30, 0, 7}}, []try{{2, 1, 20, 100, 0, 0, 0}}, 0},
		{"boundary: at the start of a try, at its end, and 10 s after", []socketStep{{-9, 2}, {20, 1}, {25, 2}},
			[]sample{{19, 0, 0}, {20, 0, 1}, {25, 0, 3}, {35, 0, 7}}, []try{{2, 1, 20, 25, 0, 1, 2}}, 4},
		{"boundary: a drop at the end of the measured time", nil, []sample{{99, 0, 0}, {100, 0, 5}}, nil, 0},
		{"boundary: no samples, no steps", nil, nil, nil, 0},
		{"corner: a try that began in the warm-up is none", []socketStep{{-60, 2}, {-9, 1}}, []sample{{1, 0, 0}, {2, 0, 4}}, nil, 4},
		{"corner: from 4 to 2 to 1 is one try", []socketStep{{-9, 4}, {20, 2}, {50, 1}, {60, 4}}, []sample{{19, 0, 0}, {55, 50, 2}}, []try{{4, 1, 20, 60, 0.5, 2, 0}}, 0},
		{"corner: one that has not ended", []socketStep{{-9, 2}, {90, 1}}, []sample{{89, 0, 0}, {95, 10, 1}}, []try{{2, 1, 90, 100, 0.1, 1, 0}}, 0},
		{"corner: the sockets are closed, so their drops are gone", nil, []sample{{1, 0, 9}, {2, 0, 0}}, nil, 0},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			got, other := findTries(tt.steps, tt.samples, 100, 100, 10)
			if !slices.Equal(got, tt.expected) || other != tt.other {
				t.Errorf("got %v and %v other drops, expected %v and %v", got, other, tt.expected, tt.other)
			}
		})
	}
}

func TestReadTries(t *testing.T) {
	const (
		summary = `{"warm_end_unix": 1000, "measure_end_unix": 1100, "sockets": {"changes": [{"t": -9, "n": 2}, {"t": 20, "n": 1}]}}`
		rxq     = "t,bytes,drops\n999,0,0\n1021,50,2\n1101,0,2\n"
	)
	tests := []struct {
		description  string
		summary, rxq string // empty: no such file
		expected     int    // tries; -1 for an error
	}{
		{"positive: one try", summary, rxq, 1},
		{"negative: no rxq.csv", summary, "", -1},
		{"negative: no summary", "", rxq, -1},
		{"negative: an engine that does not tell its sockets", `{"warm_end_unix": 1000, "measure_end_unix": 1100}`, rxq, -1},
		{"boundary: the looks end just before the measured time", summary, "t,bytes,drops\n999,0,0\n1099.9,0,2\n", -1},
		{"boundary: the looks begin just after the warm-up", summary, "t,bytes,drops\n1000.1,0,0\n1101,0,2\n", -1},
		{"corner: a summary that is cut", summary[:40], rxq, -1},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			dir := t.TempDir()
			for name, text := range map[string]string{"summary.json": tt.summary, "rxq.csv": tt.rxq} {
				if text == "" {
					continue
				}
				if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			got, _, err := readTries(dir, 100, 10)
			if (err != nil) != (tt.expected < 0) || (err == nil && len(got) != tt.expected) {
				t.Errorf("got %v, %v; expected %d tries", got, err, tt.expected)
			}
		})
	}
}

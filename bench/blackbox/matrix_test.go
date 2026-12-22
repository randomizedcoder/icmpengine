package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestMatrixRowsAreValid(t *testing.T) {
	seen := map[string]bool{}
	for _, r := range Matrix() {
		if err := r.Validate(); err != nil {
			t.Error(err)
		}
		if seen[r.ID] {
			t.Errorf("row id %s is used twice", r.ID)
		}
		seen[r.ID] = true
	}
	for _, id := range []string{"T1", "T6", "R2-65k", "D2", "C1-1k", "X2"} {
		if !seen[id] {
			t.Errorf("row %s is missing", id)
		}
	}
}

func TestRowValidate(t *testing.T) {
	ok := base("Z", "a row", "a result")
	tests := []struct {
		description string
		change      func(*Row)
		expected    bool // valid
	}{
		{description: "positive: the base case", change: func(*Row) {}, expected: true},
		{description: "positive: IPv6", change: func(r *Row) { r.Family = 6 }, expected: true},
		{description: "boundary: one target", change: func(r *Row) { r.Targets = 1 }, expected: true},
		{description: "boundary: most targets", change: func(r *Row) { r.Targets = maxTargets }, expected: true},
		{description: "boundary: jitter equal to delay", change: func(r *Row) { r.DelayMS, r.JitterMS = 50, 50 }, expected: true},
		{description: "boundary: largest payload", change: func(r *Row) { r.Payload = 65500 }, expected: true},
		{description: "negative: no description", change: func(r *Row) { r.Description = "" }, expected: false},
		{description: "negative: no expected result", change: func(r *Row) { r.Expected = "" }, expected: false},
		{description: "negative: no targets", change: func(r *Row) { r.Targets = 0 }, expected: false},
		{description: "negative: too many targets", change: func(r *Row) { r.Targets = maxTargets + 1 }, expected: false},
		{description: "negative: family 5", change: func(r *Row) { r.Family = 5 }, expected: false},
		{description: "negative: dead share above 100", change: func(r *Row) { r.DeadPct = 101 }, expected: false},
		{description: "negative: payload too large", change: func(r *Row) { r.Payload = 65501 }, expected: false},
		{description: "negative: zero interval", change: func(r *Row) { r.IntervalS = 0 }, expected: false},
		{description: "corner: jitter larger than delay", change: func(r *Row) { r.DelayMS, r.JitterMS = 10, 20 }, expected: false},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			r := ok
			tt.change(&r)
			if got := r.Validate() == nil; got != tt.expected {
				t.Errorf("valid = %t, expected %t (%v)", got, tt.expected, r.Validate())
			}
		})
	}
}

func TestRowWriteEnv(t *testing.T) {
	tests := []struct {
		description string
		id          string
		expected    []string
	}{
		{description: "positive: sweep row", id: "T3", expected: []string{"ROW=T3\n", "TARGETS=10000\n", "CPUS=8\n", "DEAD_PCT=0\n", "DONT_FRAGMENT=0\n"}},
		{description: "positive: dead targets", id: "D2", expected: []string{"TARGETS=65536\n", "DEAD_PCT=50\n"}},
		{description: "positive: delay and jitter", id: "R2-1k", expected: []string{"TARGETS=1000\n", "DELAY_MS=200\n", "JITTER_MS=50\n"}},
		{description: "positive: don't fragment", id: "P2", expected: []string{"PAYLOAD=9000\n", "DONT_FRAGMENT=1\n"}},
		{description: "boundary: low file descriptor limit", id: "X2", expected: []string{"NOFILE=1024\n"}},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			r, ok := FindRow(tt.id)
			if !ok {
				t.Fatalf("no row %s", tt.id)
			}
			var b bytes.Buffer
			r.WriteEnv(&b)
			for _, want := range tt.expected {
				if !strings.Contains(b.String(), want) {
					t.Errorf("output lacks %q:\n%s", want, b.String())
				}
			}
		})
	}
	if _, ok := FindRow("nope"); ok {
		t.Error("negative: FindRow found a row that does not exist")
	}
}

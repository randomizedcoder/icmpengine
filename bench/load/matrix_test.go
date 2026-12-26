package main

import (
	"bytes"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestMatrix(t *testing.T) {
	seen := map[string]bool{}
	for _, r := range Matrix() {
		if seen[r.ID] {
			t.Errorf("duplicate row id %s", r.ID)
		}
		seen[r.ID] = true
		if err := r.Validate(); err != nil {
			t.Errorf("%v", err)
		}
		if r.Description == "" || r.Expected == "" {
			t.Errorf("%s: no description or expected outcome", r.ID)
		}
	}
	for _, id := range []string{"A1-1k", "B1-400k", "C1-8972", "D3", "F1", "F9", "G1", "H0", "H1-50", "H1-200", "H2-20", "H2-40", "H3", "H4", "H5", "H6"} {
		if !seen[id] {
			t.Errorf("row %s is missing", id)
		}
	}
}

func TestRowValidate(t *testing.T) {
	ok := base("X", "d", "e")
	// Enough prefixes for more targets than a netem queue has room for.
	crowd := with(ok, func(r *Row) { r.Responders, r.Family, r.Count, r.LossPct = "hp2+hp3", 46, 1, 1 })
	tests := []struct {
		description string
		row         Row
		expectedErr string // "" for valid
	}{
		{description: "positive: the base case", row: ok},
		{description: "positive: two responders hold up to 131072 targets", row: with(ok, func(r *Row) { r.Responders, r.Targets, r.Count = "hp2+hp3", 131072, 1 })},
		{description: "boundary: a Ping of exactly 2 s", row: with(ok, func(r *Row) { r.IntervalUS, r.Count = 200000, 10 })},
		{description: "negative: a Ping of over 2 s", row: with(ok, func(r *Row) { r.IntervalUS, r.Count = 200000, 11 }), expectedErr: "one Ping takes"},
		{description: "negative: dead targets wait out the timeout", row: with(ok, func(r *Row) { r.DeadPct = 10 }), expectedErr: "one Ping takes"},
		{description: "negative: more targets than one responder holds", row: with(ok, func(r *Row) { r.Targets = 65537 }), expectedErr: "targets"},
		{description: "negative: unknown mix", row: with(ok, func(r *Row) { r.Mix = "moon" }), expectedErr: "unknown mix"},
		{description: "negative: mix with its own delay", row: with(ok, func(r *Row) { r.Mix, r.DelayMS, r.Count = "late", 5, 10 }), expectedErr: "own delay"},
		{description: "negative: unknown special", row: with(ok, func(r *Row) { r.Special = "flood" }), expectedErr: "unknown special"},
		{description: "negative: unknown backend", row: with(ok, func(r *Row) { r.Backend = "list" }), expectedErr: "unknown backend"},
		{description: "negative: reorder without a delay", row: with(ok, func(r *Row) { r.Netem = "reorder 25%" }), expectedErr: "reorder needs a delay"},
		{description: "negative: family 5", row: with(ok, func(r *Row) { r.Family = 5 }), expectedErr: "family"},
		{description: "positive: several timeouts", row: with(ok, func(r *Row) { r.TimeoutMS, r.TimeoutsMS = 0, []int{100, 200} })},
		{description: "negative: one timeout and several", row: with(ok, func(r *Row) { r.TimeoutsMS = []int{100, 200} }), expectedErr: "both one timeout"},
		{description: "negative: no timeout", row: with(ok, func(r *Row) { r.TimeoutMS = 0 }), expectedErr: "out of range"},
		{description: "negative: one of several timeouts is 0", row: with(ok, func(r *Row) { r.TimeoutMS, r.TimeoutsMS = 0, []int{100, 0} }), expectedErr: "out of range"},
		{description: "negative: targets per responder reach 90 % of the netem limit", row: with(crowd, func(r *Row) { r.Targets = 180000 }), expectedErr: "can fill its netem queue"},
		{description: "boundary: targets per responder 1 below 90 %", row: with(crowd, func(r *Row) { r.Targets = 179998 })},
		{description: "corner: as many targets without netem have no queue to fill", row: with(crowd, func(r *Row) { r.Targets, r.LossPct = 180000, 0 })},
		{description: "boundary: shortest timeout 1 ms above the delay", row: with(ok, func(r *Row) { r.DelayMS, r.Count = 99, 10 })},
		{description: "boundary: timeout equal to the delay", row: with(ok, func(r *Row) { r.DelayMS, r.Count = 100, 10 }), expectedErr: "wants late replies"},
		{description: "corner: only the shortest timeout is below the delay", row: with(ok, func(r *Row) { r.DelayMS, r.TimeoutMS, r.TimeoutsMS, r.Count = 200, 0, []int{1000, 100}, 1 }), expectedErr: "wants late replies"},
		{description: "corner: the same, late on purpose", row: with(ok, func(r *Row) {
			r.DelayMS, r.TimeoutMS, r.TimeoutsMS, r.Count, r.LateOK = 200, 0, []int{1000, 100}, 1, true
		})},
		{description: "corner: a band of the mix slower than the timeout", row: with(ok, func(r *Row) { r.Mix, r.Count = "internet", 1 }), expectedErr: "wants late replies"},
		{description: "corner: id with a slash would break the results path", row: with(ok, func(r *Row) { r.ID = "A/1" }), expectedErr: "slash"},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			err := tt.row.Validate()
			if tt.expectedErr == "" {
				if err != nil {
					t.Fatalf("error = %v, expected none", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.expectedErr) {
				t.Fatalf("error = %v, expected one containing %q", err, tt.expectedErr)
			}
		})
	}
}

func TestLivePrefixes(t *testing.T) {
	tests := []struct {
		description string
		row         Row
		expected    []string
	}{
		{description: "positive: hp2, IPv4", row: Row{Responders: "hp2", Family: 4}, expected: []string{liveHP2v4}},
		{description: "positive: both responders, IPv6", row: Row{Responders: "hp2+hp3", Family: 6}, expected: []string{liveHP2v6, liveHP3v6}},
		{description: "positive: dual stack on hp2", row: Row{Responders: "hp2", Family: 46}, expected: []string{liveHP2v4, liveHP2v6}},
		{description: "corner: unreachable rows use their own prefix", row: Row{Responders: "hp2", Family: 4, Special: "unreach"}, expected: []string{unreachV4}},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			if got := tt.row.LivePrefixes(); !slices.Equal(got, tt.expected) {
				t.Errorf("got %v, expected %v", got, tt.expected)
			}
		})
	}
}

func TestFloorFor(t *testing.T) {
	tests := []struct {
		description       string
		delayMS, jitterMS int
		expected          time.Duration
	}{
		{description: "positive: no jitter, half a millisecond below the delay", delayMS: 50, expected: 49500 * time.Microsecond},
		{description: "positive: four standard deviations below", delayMS: 20, jitterMS: 3, expected: 7500 * time.Microsecond},
		{description: "boundary: no delay, no floor", delayMS: 0, expected: 0},
		{description: "boundary: the smallest delay, 1 ms, gives the smallest floor", delayMS: 1, jitterMS: 0, expected: 500 * time.Microsecond},
		{description: "corner: jitter larger than a quarter of the delay gives no floor", delayMS: 10, jitterMS: 5, expected: 0},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			if got := floorFor(tt.delayMS, tt.jitterMS); got != tt.expected {
				t.Errorf("got %s, expected %s", got, tt.expected)
			}
		})
	}
}

func TestImpossibleRTT(t *testing.T) {
	ms := time.Millisecond
	tests := []struct {
		description string
		rtt, floor  time.Duration
		expected    bool
	}{
		{description: "positive: RTT above the floor is possible", rtt: 51 * ms, floor: 49 * ms, expected: false},
		{description: "negative: RTT below the floor is impossible", rtt: 1 * ms, floor: 49 * ms, expected: true},
		{description: "boundary: RTT equal to the floor is possible", rtt: 49 * ms, floor: 49 * ms, expected: false},
		{description: "corner: no floor (no netem), nothing is impossible", rtt: 0, floor: 0, expected: false},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			if got := impossible(tt.rtt, tt.floor); got != tt.expected {
				t.Errorf("got %t, expected %t", got, tt.expected)
			}
		})
	}
}

func TestRowFloors(t *testing.T) {
	late := Row{Mix: "late"}.Floors()
	if late[0] != 49500*time.Microsecond || late[1] != 0 {
		t.Errorf("late mix floors %v, expected 49.5 ms in band 0 and none elsewhere", late)
	}
	one := Row{DelayMS: 20}.Floors()
	for b, f := range one {
		if f != 19500*time.Microsecond {
			t.Errorf("band %d floor %s, expected 19.5 ms", b, f)
		}
	}
}

func TestWriteEnv(t *testing.T) {
	tests := []struct {
		description string
		row         string
		expected    []string
	}{
		{description: "positive: two responders", row: "D1",
			expected: []string{`ROW="D1"`, `RESPONDERS="hp2 hp3"`, `LIVE="10.20.0.0/16,10.30.0.0/16"`, "TARGETS=1000", `DEAD="10.21.0.0/16"`}},
		{description: "boundary: one timeout leaves the list empty", row: "H1-200", expected: []string{"TIMEOUT_MS=1000", `TIMEOUTS=""`, "DELAY_MS=200"}},
		{description: "positive: several timeouts, as -timeouts takes them", row: "H5", expected: []string{"TIMEOUT_MS=0", `TIMEOUTS="500ms,1000ms,2000ms"`}},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			r, ok := FindRow(tt.row)
			if !ok {
				t.Fatalf("no row %s", tt.row)
			}
			var b bytes.Buffer
			r.WriteEnv(&b)
			for _, want := range tt.expected {
				if !strings.Contains(b.String(), want+"\n") {
					t.Errorf("env lacks %s:\n%s", want, b.String())
				}
			}
		})
	}
}

func TestClosedCount(t *testing.T) {
	tests := []struct {
		description   string
		targets, cpus int
		expected      int
	}{
		{description: "positive: 1 target, 8 CPUs", targets: 1, cpus: 8, expected: 100},
		{description: "positive: 10,000 targets, 8 CPUs", targets: 10000, cpus: 8, expected: 30},
		{description: "positive: 10,000 targets, 2 CPUs", targets: 10000, cpus: 2, expected: 20},
		{description: "boundary: 16 CPUs count no more than 3", targets: 10000, cpus: 16, expected: 30},
		{description: "boundary: 300,000 targets", targets: 300000, cpus: 8, expected: 1},
		{description: "corner: 65,536 targets, 1 CPU", targets: 65536, cpus: 1, expected: 1},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			if got := closedCount(tt.targets, tt.cpus); got != tt.expected {
				t.Errorf("closedCount(%d, %d) = %d, expected %d", tt.targets, tt.cpus, got, tt.expected)
			}
		})
	}
}

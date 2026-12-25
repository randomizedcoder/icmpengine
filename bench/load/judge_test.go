package main

import (
	"slices"
	"strings"
	"testing"
)

// goodJudgeData is an experiment in which every policy qualifies with no regret.
func goodJudgeData() judgeData {
	d := judgeData{}
	for _, v := range append(slices.Clone(judgeFixed), judgePolicies...) {
		d[v] = map[string][]judgeRun{}
		for _, row := range judgeRows {
			for range judgeRepeatsMin {
				r := judgeRun{Rate: 1000, CPU: 10, Success: 100}
				if row == "S1" && slices.Contains(judgePolicies, v) {
					r.Changes = []SocketChange{{31, 2}, {31.5, 4}, {71, 1}}
				}
				d[v][row] = append(d[v][row], r)
			}
		}
	}
	return d
}

func changes(n int) []SocketChange {
	out := []SocketChange{{31, 2}, {71, 1}}
	for i := len(out); i < n; i++ {
		out = append(out, SocketChange{T: 72 + float64(i), N: 1 + (i+1)%2})
	}
	return out
}

func TestJudgePolicy(t *testing.T) {
	const p = "queue"
	all := func(row string, f func(*judgeRun)) func(judgeData) {
		return func(d judgeData) {
			for i := range d[p][row] {
				f(&d[p][row][i])
			}
		}
	}
	one := func(row string, f func(*judgeRun)) func(judgeData) {
		return func(d judgeData) { f(&d[p][row][1]) }
	}
	tests := []struct {
		description string
		change      func(judgeData)
		expected    string // the only rule that failed; empty if it qualifies
	}{
		{"positive: as good as the best everywhere", func(judgeData) {}, ""},
		{"positive: better than any fixed number", all("A1-1k", func(r *judgeRun) { r.Rate = 1100 }), ""},
		{"negative: slow in A1-1k", all("A1-1k", func(r *judgeRun) { r.Rate = 900 }), "A1-1k: rate 10.0 % below"},
		{"negative: dear in F1", all("F1", func(r *judgeRun) { r.CPU = 11 }), "F1: CPU per packet 10.0 % above"},
		{"negative: replies lost in A5-c1", all("A5-c1", func(r *judgeRun) { r.Success = 99 }), "A5-c1: success 99.00"},
		{"negative: S1 grows late in one run", one("S1", func(r *judgeRun) { r.Changes = []SocketChange{{33, 2}, {71, 1}} }), "S1: run 2 did not grow"},
		{"negative: S1 never shrinks in one run", one("S1", func(r *judgeRun) { r.Changes = []SocketChange{{31, 2}} }), "S1: run 2 did not shrink"},
		{"boundary: rate 5 % below the best", all("H6", func(r *judgeRun) { r.Rate = 950 }), ""},
		{"boundary: rate just over 5 % below", all("H6", func(r *judgeRun) { r.Rate = 949 }), "H6: rate 5.1 %"},
		{"boundary: CPU 5 % above the cheapest", all("H0", func(r *judgeRun) { r.CPU = 10.5 }), ""},
		{"boundary: CPU just over 5 % above", all("H0", func(r *judgeRun) { r.CPU = 10.51 }), "H0: CPU per packet 5.1 %"},
		{"boundary: success 0.1 points lower", all("S2", func(r *judgeRun) { r.Success = 99.9 }), ""},
		{"boundary: success just over 0.1 points lower", all("S2", func(r *judgeRun) { r.Success = 99.89 }), "S2: success 99.89"},
		{"boundary: 6 changes in S1", all("S1", func(r *judgeRun) { r.Changes = changes(6) }), ""},
		{"boundary: 7 changes in one run of S1", one("S1", func(r *judgeRun) { r.Changes = changes(7) }), "S1: 7 changes"},
		{"boundary: 18 changes in S2", all("S2", func(r *judgeRun) { r.Changes = changes(18) }), ""},
		{"boundary: 19 changes in S2", one("S2", func(r *judgeRun) { r.Changes = changes(19) }), "S2: 19 changes"},
		{"boundary: S1 grows exactly 2 s after the start", all("S1", func(r *judgeRun) { r.Changes = []SocketChange{{32, 2}, {60, 1}} }), ""},
		{"corner: one slow run of three is not the median", one("A1-1k", func(r *judgeRun) { r.Rate = 1 }), ""},
		{"corner: slow in a row without a rate rule is only regret", all("A1-100", func(r *judgeRun) { r.Rate = 700 }), ""},
		{"corner: S1 at 2 sockets since the warm-up still grows", all("S1", func(r *judgeRun) { r.Changes = []SocketChange{{-9, 2}, {30.6, 4}, {70, 2}} }), ""},
		{"corner: a run missing", func(d judgeData) { d[p]["A1-1"] = d[p]["A1-1"][:2] }, "A1-1: 2 valid runs"},
		{"corner: no runs with 1 socket", func(d judgeData) { delete(d["s1"], "S2") }, "S2: no runs with 1 socket"},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			d := goodJudgeData()
			tt.change(d)
			got := judgePolicy(d, p).Failed
			if tt.expected == "" {
				if len(got) != 0 {
					t.Errorf("failed %q, want none", got)
				}
			} else if len(got) != 1 || !strings.HasPrefix(got[0], tt.expected) {
				t.Errorf("failed %q, want only %q", got, tt.expected)
			}
		})
	}
}

func TestWinner(t *testing.T) {
	v := func(policy string, worst float64, failed ...string) verdict {
		return verdict{Policy: policy, Worst: worst, Failed: failed}
	}
	tests := []struct {
		description string
		verdicts    []verdict
		expected    string
	}{
		{"positive: the smallest regret", []verdict{v("queue", 9), v("standing", 2), v("climb", 4)}, "standing"},
		{"negative: none qualifies", []verdict{v("queue", 0, "x"), v("standing", 0, "x")}, ""},
		{"negative: the best one does not qualify", []verdict{v("queue", 9), v("standing", 0, "x")}, "queue"},
		{"boundary: 1 point apart, the simpler", []verdict{v("queue", 3), v("standing", 2)}, "queue"},
		{"boundary: more than 1 point apart", []verdict{v("queue", 3.1), v("standing", 2)}, "standing"},
		{"corner: each within 1 point of the next, but not of the best", []verdict{v("queue", 3.8), v("standing", 2.9), v("climb", 2)}, "standing"},
		{"corner: better than every fixed number", []verdict{v("queue", 0), v("standing", -3)}, "standing"},
		{"corner: nothing to judge", nil, ""},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			if got := winner(tt.verdicts); got != tt.expected {
				t.Errorf("winner %q, want %q", got, tt.expected)
			}
		})
	}
}

// TestJudgeRegret: rate in one row and CPU in another, and the worst of them.
func TestJudgeRegret(t *testing.T) {
	d := goodJudgeData()
	for i := range d["climb"]["A1-100"] {
		d["climb"]["A1-100"][i].Rate = 800
		d["climb"]["F1"][i].CPU = 10.2
		d["s4"]["A1-100"][i].Rate = 1600
	}
	v := judgePolicy(d, "climb")
	if v.WorstRow != "A1-100" || v.Worst < 49.9 || v.Worst > 50.1 || v.Regret["F1"] < 1.9 || v.Regret["F1"] > 2.1 {
		t.Errorf("worst %.2f in %s, all %v; want 50 in A1-100 and 2 in F1", v.Worst, v.WorstRow, v.Regret)
	}
	if _, ok := v.Regret["S1"]; ok {
		t.Error("S1 has a regret")
	}
}

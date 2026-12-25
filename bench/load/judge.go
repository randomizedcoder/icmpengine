package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"slices"
)

// The rules of the auto-sockets experiment, docs/experiments/auto-sockets.md,
// written before its runs.
const (
	judgeRatePct    = 5   // the rate may be this much below the best fixed number
	judgeCPUPct     = 5   // and the CPU per packet this much above the cheapest
	judgeSuccess    = 0.1 // points of success below 1 socket
	judgeS1Changes  = 6
	judgeS2Changes  = 18
	judgeS1Start    = 30.0 // the burst of S1, in seconds of the measured time
	judgeS1End      = 60.0
	judgeS1Grow     = 2.0 // seconds to grow in
	judgeTiePoints  = 1.0 // policies this close in regret are equal: the simpler wins
	judgeOneSocket  = "s1"
	judgeRepeatsMin = 3
)

var (
	judgeFixed = []string{"s1", "s2", "s4"}
	// judgePolicies are in order of simplicity.
	judgePolicies = []string{"queue", "standing", "climb"}
	judgeRows     = []string{"A1-1", "A1-100", "A1-1k", "A1-10k", "A5-c1", "F1", "H0", "H6", "S1", "S2"}
	// Regret is in rate for these rows and in CPU per packet for the others; S1 and
	// S2 have none.
	judgeRegretRate = []string{"A1-1", "A1-100", "A1-1k", "A1-10k", "A5-c1", "H6"}
	judgeRegretCPU  = []string{"F1", "H0"}
	judgeRuleRate   = []string{"A1-1k", "A1-10k", "H6"}
	judgeRuleCPU    = []string{"A1-1", "F1", "H0"}
)

// judgeRun is what the rules need of a run.
type judgeRun struct {
	Rate, CPU, Success float64
	Changes            []SocketChange
}

// judgeData holds the valid runs by variant and row.
type judgeData map[string]map[string][]judgeRun

func (d judgeData) median(variant, row string, value func(judgeRun) float64) float64 {
	var v []float64
	for _, r := range d[variant][row] {
		v = append(v, value(r))
	}
	return median(v)
}

func judgeRate(r judgeRun) float64 { return r.Rate }
func judgeCPU(r judgeRun) float64  { return r.CPU }
func judgeOK(r judgeRun) float64   { return r.Success }

// fixed returns the medians of the fixed numbers of sockets.
func (d judgeData) fixed(row string, value func(judgeRun) float64) []float64 {
	var v []float64
	for _, name := range judgeFixed {
		if m := d.median(name, row, value); !math.IsNaN(m) {
			v = append(v, m)
		}
	}
	return v
}

// lossPct is how many percent policy's rate is below the best fixed number, and
// extraPct how many its CPU per packet is above the cheapest. NaN without data.
func (d judgeData) lossPct(policy, row string) float64 {
	f := d.fixed(row, judgeRate)
	if len(f) == 0 {
		return math.NaN()
	}
	return 100 * (1 - d.median(policy, row, judgeRate)/slices.Max(f))
}

func (d judgeData) extraPct(policy, row string) float64 {
	f := d.fixed(row, judgeCPU)
	if len(f) == 0 {
		return math.NaN()
	}
	return 100 * (d.median(policy, row, judgeCPU)/slices.Min(f) - 1)
}

// verdict is what the rules say of a policy.
type verdict struct {
	Policy   string
	Failed   []string // the rules it missed; it qualifies without any
	Regret   map[string]float64
	Worst    float64 // the largest regret
	WorstRow string
}

// over is whether v is above limit. Rounding must not fail a run that is at it.
func over(v, limit float64) bool { return v > limit+1e-9 }

func judgePolicy(d judgeData, policy string) verdict {
	v := verdict{Policy: policy, Regret: map[string]float64{}, Worst: math.Inf(-1)}
	fail := func(format string, args ...any) { v.Failed = append(v.Failed, fmt.Sprintf(format, args...)) }
	for _, row := range judgeRows {
		runs := d[policy][row]
		if len(runs) < judgeRepeatsMin {
			fail("%s: %d valid runs, want %d", row, len(runs), judgeRepeatsMin)
			continue
		}
		one, own := d.median(judgeOneSocket, row, judgeOK), d.median(policy, row, judgeOK)
		if math.IsNaN(one) {
			fail("%s: no runs with 1 socket", row)
			continue
		}
		if over(one-own, judgeSuccess) {
			fail("%s: success %.2f %%, with 1 socket %.2f %%", row, own, one)
		}
		loss, extra := d.lossPct(policy, row), d.extraPct(policy, row)
		if slices.Contains(judgeRuleRate, row) && over(loss, judgeRatePct) {
			fail("%s: rate %.1f %% below the best", row, loss)
		}
		if slices.Contains(judgeRuleCPU, row) && over(extra, judgeCPUPct) {
			fail("%s: CPU per packet %.1f %% above the cheapest", row, extra)
		}
		if slices.Contains(judgeRegretRate, row) {
			v.Regret[row] = loss
		} else if slices.Contains(judgeRegretCPU, row) {
			v.Regret[row] = extra
		}
		if r, ok := v.Regret[row]; ok && r > v.Worst {
			v.Worst, v.WorstRow = r, row
		}
		most := 0
		for _, r := range runs {
			most = max(most, len(r.Changes))
		}
		switch row {
		case "S1":
			if most > judgeS1Changes {
				fail("S1: %d changes, at most %d", most, judgeS1Changes)
			}
			for i, r := range runs {
				grew, shrank := followsBurst(r.Changes)
				if !grew {
					fail("S1: run %d did not grow within %.0f s of the burst", i+1, judgeS1Grow)
				}
				if !shrank {
					fail("S1: run %d did not shrink after the burst", i+1)
				}
			}
		case "S2":
			if most > judgeS2Changes {
				fail("S2: %d changes, at most %d", most, judgeS2Changes)
			}
		}
	}
	return v
}

// followsBurst is whether the number of sockets, 1 at first, rose within
// judgeS1Grow of the start of S1's burst, and fell after its end.
func followsBurst(changes []SocketChange) (grew, shrank bool) {
	now := 1
	for _, c := range changes {
		if c.N > now && c.T >= judgeS1Start && c.T <= judgeS1Start+judgeS1Grow {
			grew = true
		}
		if c.N < now && c.T >= judgeS1End {
			shrank = true
		}
		now = c.N
	}
	return grew, shrank
}

// winner returns the qualifying policy with the smallest worst regret. Of those
// within judgeTiePoints of it the first, which is the simplest. Empty if none does.
func winner(verdicts []verdict) string {
	least := math.Inf(1)
	for _, v := range verdicts {
		if len(v.Failed) == 0 {
			least = min(least, v.Worst)
		}
	}
	for _, v := range verdicts {
		if len(v.Failed) == 0 && !over(v.Worst-least, judgeTiePoints) {
			return v.Policy
		}
	}
	return ""
}

// writeVerdicts writes Markdown.
func writeVerdicts(w io.Writer, d judgeData) {
	fmt.Fprint(w, "| row |")
	variants := append(slices.Clone(judgeFixed), judgePolicies...)
	for _, v := range variants {
		fmt.Fprintf(w, " `%s` |", v)
	}
	fmt.Fprintln(w, "\n|---|---|---|---|---|---|---|")
	for _, row := range judgeRows {
		fmt.Fprintf(w, "| %s |", row)
		for _, v := range variants {
			if len(d[v][row]) == 0 {
				fmt.Fprint(w, " |")
				continue
			}
			fmt.Fprintf(w, " %.0f/s, %.2f µs, %.2f %%", d.median(v, row, judgeRate), d.median(v, row, judgeCPU), d.median(v, row, judgeOK))
			if slices.Contains(judgePolicies, v) {
				most := 0
				for _, r := range d[v][row] {
					most = max(most, len(r.Changes))
				}
				fmt.Fprintf(w, ", %d changes", most)
			}
			fmt.Fprint(w, " |")
		}
		fmt.Fprintln(w)
	}
	var verdicts []verdict
	for _, p := range judgePolicies {
		v := judgePolicy(d, p)
		verdicts = append(verdicts, v)
		if len(v.Failed) == 0 {
			fmt.Fprintf(w, "\n`%s` qualifies.", p)
		} else {
			fmt.Fprintf(w, "\n`%s` does not qualify:\n\n", p)
			for _, f := range v.Failed {
				fmt.Fprintf(w, "- %s\n", f)
			}
		}
		if v.WorstRow != "" {
			fmt.Fprintf(w, "\nIts largest regret is %.1f %%, in %s. All, in percent:", v.Worst, v.WorstRow)
			for _, row := range judgeRows {
				if r, ok := v.Regret[row]; ok {
					fmt.Fprintf(w, " %s %.1f", row, r)
				}
			}
			fmt.Fprintln(w)
		}
	}
	if name := winner(verdicts); name != "" {
		fmt.Fprintf(w, "\nThe winner is `%s`.\n", name)
	} else {
		fmt.Fprint(w, "\nNo policy qualifies: the default stays 1 socket.\n")
	}
}

// loadJudgeData reads the variants' runs under root. Invalid ones are left out and
// named on log.
func loadJudgeData(root string, log io.Writer) (judgeData, error) {
	d := judgeData{}
	var errs []error
	for _, v := range append(slices.Clone(judgeFixed), judgePolicies...) {
		runs, err := loadRuns(filepath.Join(root, v))
		errs = append(errs, err)
		d[v] = map[string][]judgeRun{}
		for _, r := range runs {
			if !r.Valid {
				fmt.Fprintf(log, "left out: %s: %s\n", r.Dir, r.Reason)
				continue
			}
			j := judgeRun{Rate: r.Summary.SentPerS, CPU: r.Values["cpu_us_per_packet"], Success: r.Summary.LiveSuccessPct}
			if r.Summary.Sockets != nil {
				j.Changes = r.Summary.Sockets.Changes
			}
			row := r.Params["ROW"]
			d[v][row] = append(d[v][row], j)
		}
	}
	return d, errors.Join(errs...)
}

func cmdJudge(args []string) error {
	fs := flag.NewFlagSet("judge", flag.ExitOnError)
	root := fs.String("dir", "", "results directory of the auto-sockets experiment, with its raw run data")
	_ = fs.Parse(args)
	if *root == "" {
		return errors.New("judge: -dir is needed")
	}
	d, err := loadJudgeData(*root, os.Stderr)
	writeVerdicts(os.Stdout, d)
	return err
}

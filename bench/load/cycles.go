package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"path/filepath"
	"strconv"
	"time"
)

// The rules of docs/experiments/scale-cycles.md. Times are in seconds, shares in %.
const (
	cycleDown       = 25.0  // from its end to 1; no rule for a light load that is shorter
	cycleRunOK      = 99.99 // success of the run
	cycleOK         = 99.9  // success of each cycle
	cycleChanges    = 4     // changes in a cycle without a trial: 1 to 2 to 4 to 2 to 1
	driftCycles     = 25    // a run of fewer has no rules for drift and leaks
	driftSpan       = 12    // cycles compared at each end, the very first left out
	driftTime       = 1.0   // the later cycles may take this much longer
	driftGoroutines = 10.0  // and have this many goroutines more
	driftRSSPct     = 10.0  // and this much more memory
)

// cycleLimits are the limits that an experiment can set, in seconds.
type cycleLimits struct {
	up   float64 // from the start of a burst to 2 sockets
	full float64 // and to all; 0 for no rule
}

var defaultLimits = cycleLimits{up: 2, full: 5}

// cycle is one burst and the light load after it.
type cycle struct {
	up, full, down       float64 // as in the rules; +Inf for never
	changes              int
	sent, ok             uint64
	rss, fds, goroutines float64 // at the end of the light load
}

func (c cycle) successPct() float64 {
	if c.sent == 0 {
		return 0
	}
	return 100 * float64(c.ok) / float64(c.sent)
}

// cycleRun is a run of row S3.
type cycleRun struct {
	on, off    float64
	successPct float64
	cycles     []cycle
}

// reached is how long after from the number of sockets is one that want accepts: 0
// if it is one already, +Inf if there is none before to. An engine starts with 1.
func reached(changes []SocketChange, from, to float64, want func(n int) bool) float64 {
	n := 1
	for _, c := range changes {
		if c.T > from {
			break
		}
		n = c.N
	}
	if want(n) {
		return 0
	}
	for _, c := range changes {
		if c.T > from && c.T < to && want(c.N) {
			return c.T - from
		}
	}
	return math.Inf(1)
}

// cyclesOf splits a run into its cycles. samples are those of the engine's process.
func cyclesOf(r RunResult, samples []Sample) (cycleRun, error) {
	if r.Params["SPECIAL"] != "cycles" {
		return cycleRun{}, errors.New("not a run in cycles")
	}
	var num [4]int
	for i, k := range []string{"BURST_ON_S", "BURST_OFF_S", "CYCLES", "AUTO_SOCKETS"} {
		n, err := strconv.Atoi(r.Params[k])
		if err != nil || n <= 0 {
			return cycleRun{}, fmt.Errorf("%s=%q in params.env, want a number above 0", k, r.Params[k])
		}
		num[i] = n
	}
	on, off, count, limit := num[0], num[1], num[2], num[3]
	s := r.Summary
	if s.Sockets == nil {
		return cycleRun{}, errors.New("the engine did not tell its number of sockets")
	}
	warm := int(math.Round(s.WarmEndUnix - s.StartUnix))
	if n := warm + count*(on+off); len(s.PerSecondSent) < n || len(s.PerSecondOK) < n {
		return cycleRun{}, fmt.Errorf("the run has %d seconds, want %d", min(len(s.PerSecondSent), len(s.PerSecondOK)), n)
	}
	out := cycleRun{on: float64(on), off: float64(off), successPct: s.LiveSuccessPct}
	changes := s.Sockets.Changes
	next := 0 // sample
	for i := range count {
		first := i * (on + off)
		start, burstEnd, end := float64(first), float64(first+on), float64(first+on+off)
		c := cycle{
			up:   reached(changes, start, burstEnd, func(n int) bool { return n >= min(2, limit) }),
			full: reached(changes, start, burstEnd, func(n int) bool { return n >= limit }),
			down: reached(changes, burstEnd, end, func(n int) bool { return n == 1 }),
		}
		for _, ch := range changes {
			if ch.T >= start && ch.T < end {
				c.changes++
			}
		}
		for sec := warm + first; sec < warm+first+on+off; sec++ {
			c.sent += s.PerSecondSent[sec]
			c.ok += s.PerSecondOK[sec]
		}
		var last Sample
		for ; next < len(samples) && samples[next]["t"] < s.WarmEndUnix+end; next++ {
			if samples[next]["t"] >= s.WarmEndUnix+burstEnd {
				last = samples[next]
			}
		}
		if last == nil {
			return cycleRun{}, fmt.Errorf("cycle %d: no sample of the engine's process in the light load", i+1)
		}
		for k, v := range map[string]*float64{"proc.rss_bytes": &c.rss, "proc.fds": &c.fds, "exp.go_goroutines": &c.goroutines} {
			n, ok := last[k]
			if !ok {
				return cycleRun{}, fmt.Errorf("cycle %d: no %s in the sample", i+1, k)
			}
			*v = n
		}
		out.cycles = append(out.cycles, c)
	}
	return out, nil
}

// maxChanges is how often the number of sockets may change in a cycle: up, down, and
// twice for each trial of fewer sockets that fits into the burst. The first comes
// after 30 s, each one after twice the wait of the one before.
func maxChanges(on float64) int {
	n := cycleChanges
	for wait, at := 30.0, 30.0; at <= on; at += wait {
		n += 2
		wait *= 2
	}
	return n
}

// faults are the rules that the run breaks, one line each.
func (r cycleRun) faults(most cycleLimits) []string {
	var out []string
	add := func(format string, args ...any) { out = append(out, fmt.Sprintf(format, args...)) }
	// The times have an error of a poll, 10 ms, but the limits are taken as they are;
	// tiny only makes up for the binary fractions.
	const tiny = 1e-9
	if r.successPct < cycleRunOK-tiny {
		add("run: success %.4f %%, want at least %g %%", r.successPct, cycleRunOK)
	}
	limit := maxChanges(r.on)
	for i, c := range r.cycles {
		if c.up > most.up+tiny {
			add("cycle %d: 2 sockets %s after the burst began, want at most %g s", i+1, after(c.up), most.up)
		}
		if most.full > 0 && c.full > most.full+tiny {
			add("cycle %d: all sockets %s after the burst began, want at most %g s", i+1, after(c.full), most.full)
		}
		if r.off >= cycleDown && c.down > cycleDown+tiny {
			add("cycle %d: 1 socket %s after the burst ended, want at most %g s", i+1, after(c.down), cycleDown)
		}
		if c.changes > limit {
			add("cycle %d: %d changes, want at most %d", i+1, c.changes, limit)
		}
		if p := c.successPct(); p < cycleOK-tiny {
			add("cycle %d: success %.4f %%, want at least %g %%", i+1, p, cycleOK)
		}
	}
	if len(r.cycles) < driftCycles {
		return out
	}
	ends := func(value func(cycle) float64) (early, late float64) {
		of := func(cs []cycle) float64 {
			var v []float64
			for _, c := range cs {
				v = append(v, value(c))
			}
			return median(v)
		}
		return of(r.cycles[1 : 1+driftSpan]), of(r.cycles[len(r.cycles)-driftSpan:])
	}
	slower := func(what string, value func(cycle) float64) {
		if early, late := ends(value); late > early+driftTime+tiny {
			add("drift: %s took %s at first and %s at the end", what, after(early), after(late))
		}
	}
	slower("2 sockets", func(c cycle) float64 { return c.up })
	if most.full > 0 {
		slower("all sockets", func(c cycle) float64 { return c.full })
	}
	if r.off >= cycleDown {
		slower("1 socket", func(c cycle) float64 { return c.down })
	}
	if early, late := ends(func(c cycle) float64 { return c.fds }); late > early {
		add("leak: %g descriptors at first, %g at the end", early, late)
	}
	if early, late := ends(func(c cycle) float64 { return c.goroutines }); late > early+driftGoroutines {
		add("leak: %g goroutines at first, %g at the end", early, late)
	}
	if early, late := ends(func(c cycle) float64 { return c.rss }); late > early*(1+driftRSSPct/100)+tiny {
		add("leak: %.1f MiB at first, %.1f MiB at the end", early/(1<<20), late/(1<<20))
	}
	return out
}

func after(s float64) string {
	if math.IsInf(s, 1) {
		return "never"
	}
	return fmt.Sprintf("%.2f s", s)
}

// cell is a time in the CSV, empty for never.
func cell(s float64) string {
	if math.IsInf(s, 1) {
		return ""
	}
	return fmt.Sprintf("%.2f", s)
}

// cmdCycles writes a CSV line for each cycle of the runs in args to w, and what the
// rules say about each run to verdicts. It fails if a run breaks one.
func cmdCycles(args []string, w, verdicts io.Writer) error {
	fs := flag.NewFlagSet("cycles", flag.ContinueOnError)
	fs.SetOutput(verdicts)
	seconds := func(s float64) time.Duration { return time.Duration(s * float64(time.Second)) }
	up := fs.Duration("up", seconds(defaultLimits.up), "2 sockets this long after a burst began, at most")
	full := fs.Duration("full", seconds(defaultLimits.full), "and all of them; 0 for no such rule")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *up < 0 || *full < 0 {
		return fmt.Errorf("-up %s and -full %s, want none below 0", *up, *full)
	}
	most := cycleLimits{up.Seconds(), full.Seconds()}
	args = fs.Args()
	if len(args) == 0 {
		return errors.New("usage: ieload cycles [-up 2s] [-full 5s] DIR...")
	}
	fmt.Fprintln(w, "run,cycle,up_s,full_s,down_s,changes,sent,success_pct,rss_mb,fds,goroutines")
	bad := 0
	for _, dir := range args {
		r, err := loadRun(dir)
		if err != nil {
			return err
		}
		samples, err := readSamples(filepath.Join(dir, "collect-engine.jsonl"))
		if err != nil {
			return err
		}
		run, err := cyclesOf(r, samples)
		if err != nil {
			return fmt.Errorf("%s: %w", dir, err)
		}
		for i, c := range run.cycles {
			fmt.Fprintf(w, "%s,%d,%s,%s,%s,%d,%d,%.4f,%.1f,%g,%g\n", dir, i+1, cell(c.up), cell(c.full), cell(c.down),
				c.changes, c.sent, c.successPct(), c.rss/(1<<20), c.fds, c.goroutines)
		}
		faults := run.faults(most)
		if !r.Valid {
			faults = append([]string{"not valid, repeat it: " + r.Reason}, faults...)
		}
		if len(faults) == 0 {
			fmt.Fprintf(verdicts, "%s: passes, %d cycles\n", dir, len(run.cycles))
			continue
		}
		bad++
		for _, f := range faults {
			fmt.Fprintf(verdicts, "%s: FAILS: %s\n", dir, f)
		}
	}
	if bad > 0 {
		return fmt.Errorf("%d of %d runs fail", bad, len(args))
	}
	return nil
}

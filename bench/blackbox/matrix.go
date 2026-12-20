package main

import (
	"fmt"
	"io"
	"strings"
)

// Row is one line of the test matrix in docs/blackbox-comparison.md.
type Row struct {
	ID          string
	Description string
	Expected    string

	Targets   int     // number of targets
	IntervalS int     // scrape interval, seconds
	Family    int     // 4 or 6
	DelayMS   int     // netem delay on the replies
	JitterMS  int     // netem jitter
	LossPct   float64 // netem loss
	DeadPct   int     // share of targets that never answer
	Payload   int     // ICMP payload size, 0 for the exporter's default
	DontFrag  bool    // dont_fragment in the module
	CPUs      int     // GOMAXPROCS for the exporter
	NoFile    int     // hard file descriptor limit for the exporter
	TimeoutS  int     // scrape timeout sent to the exporter
}

const (
	defaultNoFile = 524288
	maxTargets    = 65536
)

// base is the base case; every row changes one thing from it.
func base(id, description, expected string) Row {
	return Row{
		ID: id, Description: description, Expected: expected,
		Targets: 10000, IntervalS: 15, Family: 4, CPUs: 8, NoFile: defaultNoFile, TimeoutS: 10,
	}
}

func with(r Row, f func(*Row)) Row {
	f(&r)
	return r
}

var sweepSizes = []int{1000, 5000, 10000, 25000, 50000, 65536}

func sizeName(n int) string { return fmt.Sprintf("%dk", n/1000) }

// Matrix returns every row. Sweeps are expanded into one row per size.
func Matrix() []Row {
	var rows []Row
	for i, n := range sweepSizes {
		rows = append(rows, with(base(fmt.Sprintf("T%d", i+1),
			"target count sweep, "+sizeName(n)+" targets",
			"0 % failed for all variants; the difference is CPU and memory per probe"),
			func(r *Row) { r.Targets = n }))
	}
	rows = append(rows,
		with(base("I1", "slow scrape: 60 s interval, 65k targets",
			"same success as T6 at a quarter of the CPU"),
			func(r *Row) { r.IntervalS, r.Targets = 60, maxTargets }),
		with(base("R1", "short RTT: 20 ms", "reported RTT within 1 ms of 20 ms"),
			func(r *Row) { r.DelayMS = 20 }),
	)
	for _, n := range []int{1000, 10000, 65536} {
		rows = append(rows, with(base("R2-"+sizeName(n),
			"long RTT with jitter: 200 ms +- 50 ms, "+sizeName(n)+" targets",
			"up to about 900 probes open at once; N-R starts to fail, N-U and E do not"),
			func(r *Row) { r.DelayMS, r.JitterMS, r.Targets = 200, 50, n }))
	}
	rows = append(rows,
		with(base("L1", "light loss: 1 %", "about 1 % of probes fail, each after the full timeout"),
			func(r *Row) { r.LossPct = 1 }),
		with(base("L2", "heavy loss: 10 %", "about 10 % fail; live probes unaffected"),
			func(r *Row) { r.LossPct = 10 }),
		with(base("D1", "some dead targets: 10 % of 65k",
			"about 4,400 probes open at once; N-U near 4,400 sockets, E unchanged"),
			func(r *Row) { r.DeadPct, r.Targets = 10, maxTargets }),
		with(base("D2", "half dead: 50 % of 65k",
			"about 21,000 probes open at once; where N-U and E should differ most"),
			func(r *Row) { r.DeadPct, r.Targets = 50, maxTargets }),
		with(base("D3", "all dead: 100 % of 10k",
			"every probe fails at the timeout, none earlier or later"),
			func(r *Row) { r.DeadPct = 100 }),
		with(base("V6", "IPv6", "same as the base case"),
			func(r *Row) { r.Family = 6 }),
		with(base("P1", "large payload: 1,400 bytes", "higher CPU per probe, same success"),
			func(r *Row) { r.Payload = 1400 }),
		with(base("P2", "jumbo with don't fragment: 9,000 bytes", "succeeds (link MTU is 9,700)"),
			func(r *Row) { r.Payload, r.DontFrag = 9000, true }),
		with(base("P3", "too big with don't fragment: 9,800 bytes",
			"every probe fails at once with a local error, not at the timeout"),
			func(r *Row) { r.Payload, r.DontFrag = 9800, true }),
	)
	for _, n := range []int{1000, 10000, 65536} {
		rows = append(rows, with(base("C1-"+sizeName(n),
			"few CPUs: GOMAXPROCS=2, "+sizeName(n)+" targets",
			"where each backend runs out of CPU"),
			func(r *Row) { r.CPUs, r.Targets = 2, n }))
	}
	rows = append(rows,
		with(base("X2", "file descriptor limit: hard limit 1,024, 10 % of 65k dead",
			"native fails with \"too many open files\"; E unaffected"),
			func(r *Row) { r.NoFile, r.DeadPct, r.Targets = 1024, 10, maxTargets }),
	)
	return rows
}

// FindRow returns the row with the given id.
func FindRow(id string) (Row, bool) {
	for _, r := range Matrix() {
		if r.ID == id {
			return r, true
		}
	}
	return Row{}, false
}

// Validate reports the first problem with a row, or nil.
func (r Row) Validate() error {
	switch {
	case r.ID == "" || r.Description == "" || r.Expected == "":
		return fmt.Errorf("row %q: id, description and expected are all required", r.ID)
	case r.Targets < 1 || r.Targets > maxTargets:
		return fmt.Errorf("row %s: %d targets is outside 1-%d", r.ID, r.Targets, maxTargets)
	case r.IntervalS < 1:
		return fmt.Errorf("row %s: interval %d s", r.ID, r.IntervalS)
	case r.Family != 4 && r.Family != 6:
		return fmt.Errorf("row %s: family %d", r.ID, r.Family)
	case r.DeadPct < 0 || r.DeadPct > 100:
		return fmt.Errorf("row %s: dead share %d %%", r.ID, r.DeadPct)
	case r.LossPct < 0 || r.LossPct > 100:
		return fmt.Errorf("row %s: loss %g %%", r.ID, r.LossPct)
	case r.DelayMS < 0 || r.JitterMS < 0 || r.JitterMS > r.DelayMS:
		return fmt.Errorf("row %s: delay %d ms, jitter %d ms", r.ID, r.DelayMS, r.JitterMS)
	case r.Payload < 0 || r.Payload > 65500:
		return fmt.Errorf("row %s: payload %d", r.ID, r.Payload)
	case r.CPUs < 1 || r.NoFile < 64 || r.TimeoutS < 1:
		return fmt.Errorf("row %s: cpus %d, nofile %d, timeout %d s", r.ID, r.CPUs, r.NoFile, r.TimeoutS)
	}
	return nil
}

// WriteEnv writes the row as shell assignments for run.sh to source.
func (r Row) WriteEnv(w io.Writer) {
	df := 0
	if r.DontFrag {
		df = 1
	}
	fmt.Fprintf(w, "ROW=%s\nTARGETS=%d\nINTERVAL_S=%d\nFAMILY=%d\nDELAY_MS=%d\nJITTER_MS=%d\nLOSS_PCT=%g\n"+
		"DEAD_PCT=%d\nPAYLOAD=%d\nDONT_FRAGMENT=%d\nCPUS=%d\nNOFILE=%d\nTIMEOUT_S=%d\n",
		r.ID, r.Targets, r.IntervalS, r.Family, r.DelayMS, r.JitterMS, r.LossPct,
		r.DeadPct, r.Payload, df, r.CPUs, r.NoFile, r.TimeoutS)
}

// WriteMarkdown writes the whole matrix as a Markdown table.
func WriteMarkdown(w io.Writer, rows []Row) {
	fmt.Fprintln(w, "| id | description | expected |")
	fmt.Fprintln(w, "|---|---|---|")
	for _, r := range rows {
		fmt.Fprintf(w, "| %s | %s | %s |\n", r.ID, r.Description, strings.ReplaceAll(r.Expected, "|", "\\|"))
	}
}

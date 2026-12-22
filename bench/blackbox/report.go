package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// Files that run.sh leaves in a run directory.
const (
	fileParams   = "params.env"
	fileSummary  = "drive-summary.json"
	fileExporter = "collect-hp1.jsonl"
	fileResponse = "collect-hp2.jsonl"
	fileAborted  = "aborted.txt" // present only if the memory guard stopped the run
)

// maxLatePct is the share of late requests above which a run is invalid.
const maxLatePct = 1.0

// maxBandRTTErrPct is how far the median RTT of a band may be from the
// band's netem delay. Further off means the delay was not applied as planned.
const maxBandRTTErrPct = 10.0

// checkMix reports why the per-band results do not fit the mix, or "".
// A band without a successful probe is not judged: that is a result of the
// exporter, not a fault of the test.
func checkMix(name string, got []BandSummary) string {
	bands, ok := FindMix(name)
	if !ok {
		return fmt.Sprintf("no mix %q", name)
	}
	if len(got) != len(bands) {
		return fmt.Sprintf("%d bands in the driver summary, mix %s has %d", len(got), name, len(bands))
	}
	for i, b := range got {
		if b.Success == 0 {
			continue
		}
		want := float64(bands[i].DelayMS)
		if diff := b.RTTP50MS - want; diff > want*maxBandRTTErrPct/100 || -diff > want*maxBandRTTErrPct/100 {
			return fmt.Sprintf("band %d: RTT p50 %.1f ms, netem delay %.0f ms", i, b.RTTP50MS, want)
		}
	}
	return ""
}

// RunResult is one line of the results CSV.
type RunResult struct {
	Params  map[string]string
	Summary Summary

	CPUUserS, CPUSysS float64
	CPUUSPerProbe     float64
	RSSMB, HeapMB     float64
	GoroutinesMax     float64
	FDsMax            float64
	SoftnetDrops      float64

	Valid  bool
	Reason string // why the run is invalid; empty when valid
}

// readParams reads KEY=VALUE lines.
func readParams(r io.Reader) (map[string]string, error) {
	out := map[string]string{}
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("params: no '=' in %q", line)
		}
		out[k] = strings.Trim(v, `"'`)
	}
	return out, sc.Err()
}

// readSamples reads one JSON sample per line. A last line cut short by a
// stopped collector is ignored.
func readSamples(r io.Reader) ([]Sample, error) {
	var out []Sample
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		var s Sample
		if err := json.Unmarshal(sc.Bytes(), &s); err != nil {
			continue
		}
		out = append(out, s)
	}
	return out, sc.Err()
}

// window returns the samples taken between start and end (Unix seconds).
func window(samples []Sample, start, end float64) []Sample {
	var out []Sample
	for _, s := range samples {
		if t := s["t"]; t >= start && t <= end {
			out = append(out, s)
		}
	}
	return out
}

// delta is the last value of key minus the first, over samples that have it.
func delta(samples []Sample, key string) float64 {
	var first, last float64
	seen := false
	for _, s := range samples {
		v, ok := s[key]
		if !ok {
			continue
		}
		if !seen {
			first, seen = v, true
		}
		last = v
	}
	return last - first
}

func maxOf(samples []Sample, key string) float64 {
	var m float64
	for _, s := range samples {
		if v := s[key]; v > m {
			m = v
		}
	}
	return m
}

// analyse turns the raw data of one run into a RunResult.
func analyse(params map[string]string, sum Summary, exporter, responder []Sample) RunResult {
	r := RunResult{Params: params, Summary: sum, Valid: true}
	fail := func(reason string) {
		if r.Valid {
			r.Valid, r.Reason = false, reason
		}
	}

	w := window(exporter, sum.StartUnix, sum.EndUnix)
	if len(w) < 2 {
		fail("exporter not sampled in the measured time")
	} else {
		r.CPUUserS = delta(w, "proc.utime_s")
		r.CPUSysS = delta(w, "proc.stime_s")
		if sum.Requests > 0 {
			r.CPUUSPerProbe = (r.CPUUserS + r.CPUSysS) * 1e6 / float64(sum.Requests)
		}
		r.RSSMB = maxOf(w, "proc.rss_bytes") / (1 << 20)
		r.HeapMB = maxOf(w, "exp.go_memstats_heap_inuse_bytes") / (1 << 20)
		r.GoroutinesMax = maxOf(w, "exp.go_goroutines")
		r.FDsMax = maxOf(w, "proc.fds")
		r.SoftnetDrops = delta(w, "softnet.dropped")
	}

	if sum.Requests == 0 {
		fail("no requests in the measured time")
	}
	if sum.LatePct() > maxLatePct {
		fail(fmt.Sprintf("driver late on %.1f %% of requests", sum.LatePct()))
	}
	if mix := params["MIX"]; mix != "" {
		if reason := checkMix(mix, sum.Bands); reason != "" {
			fail(reason)
		}
	}
	if len(responder) < 2 {
		fail("responder not sampled")
	} else {
		in, out := "Icmp.InEchos", "Icmp.OutEchoReps"
		if params["FAMILY"] == "6" {
			in, out = "Icmp6InEchos", "Icmp6OutEchoReplies"
		}
		if lost := delta(responder, in) - delta(responder, out); lost > 0 {
			fail(fmt.Sprintf("responder did not answer %.0f requests", lost))
		}
	}
	return r
}

// loadRun reads one run directory.
func loadRun(dir string) (RunResult, error) {
	// Every file is opened under the run directory and nowhere else.
	root, err := os.OpenRoot(dir)
	if err != nil {
		return RunResult{}, err
	}
	defer root.Close()
	pf, err := root.Open(fileParams)
	if err != nil {
		return RunResult{}, err
	}
	defer pf.Close()
	params, err := readParams(pf)
	if err != nil {
		return RunResult{}, err
	}
	var sum Summary
	b, err := root.ReadFile(fileSummary)
	if err != nil {
		return RunResult{Params: params, Reason: "no driver summary"}, nil
	}
	if err := json.Unmarshal(b, &sum); err != nil {
		return RunResult{Params: params, Reason: "driver summary does not parse"}, nil
	}
	read := func(name string) []Sample {
		f, err := root.Open(name)
		if err != nil {
			return nil
		}
		defer f.Close()
		s, _ := readSamples(f)
		return s
	}
	aborted, _ := root.ReadFile(fileAborted)
	return withAbort(analyse(params, sum, read(fileExporter), read(fileResponse)), string(aborted)), nil
}

// withAbort marks a run that the memory guard stopped. That reason comes
// before any other: the rest follow from it.
func withAbort(r RunResult, note string) RunResult {
	if note = strings.TrimSpace(note); note != "" {
		r.Valid, r.Reason = false, note
	}
	return r
}

// loadRuns finds every run directory under root, in path order.
func loadRuns(root string) ([]RunResult, error) {
	var dirs []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && d.Name() == fileParams {
			dirs = append(dirs, filepath.Dir(path))
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(dirs)
	var out []RunResult
	for _, d := range dirs {
		r, err := loadRun(d)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", d, err)
		}
		out = append(out, r)
	}
	if len(out) == 0 {
		return nil, errors.New("no run directories under " + root)
	}
	return out, nil
}

var csvHeader = []string{
	"row", "variant", "run", "targets", "interval_s", "rtt_ms", "loss_pct", "dead_pct", "family", "payload", "cpus",
	"requests", "live_success_pct", "dead_success_pct", "http_errors",
	"live_http_p50_ms", "live_http_p99_ms", "live_http_p999_ms", "rtt_p50_ms", "rtt_p99_ms",
	"cpu_user_s", "cpu_sys_s", "cpu_us_per_probe", "rss_mb", "heap_mb", "goroutines_max", "fds_max",
	"softnet_drops", "late_pct", "valid", "reason", "blackbox_commit", "icmpengine_commit", "mix",
}

func ff(v float64, prec int) string { return strconv.FormatFloat(v, 'f', prec, 64) }

func (r RunResult) httpErrors() int {
	n := 0
	for _, v := range r.Summary.HTTPErrors {
		n += v
	}
	return n
}

func (r RunResult) deadSuccessPct() float64 {
	if r.Summary.DeadRequests == 0 {
		return 0
	}
	return 100 * float64(r.Summary.DeadSuccess) / float64(r.Summary.DeadRequests)
}

func (r RunResult) csvLine() []string {
	p, s := r.Params, r.Summary
	return []string{
		p["ROW"], p["VARIANT"], p["RUN"], p["TARGETS"], p["INTERVAL_S"], p["DELAY_MS"], p["LOSS_PCT"], p["DEAD_PCT"],
		p["FAMILY"], p["PAYLOAD"], p["CPUS"],
		strconv.Itoa(s.Requests), ff(s.LiveSuccessPct(), 3), ff(r.deadSuccessPct(), 3), strconv.Itoa(r.httpErrors()),
		ff(s.LiveP50MS, 3), ff(s.LiveP99MS, 3), ff(s.LiveP999MS, 3), ff(s.RTTP50MS, 3), ff(s.RTTP99MS, 3),
		ff(r.CPUUserS, 2), ff(r.CPUSysS, 2), ff(r.CPUUSPerProbe, 1), ff(r.RSSMB, 1), ff(r.HeapMB, 1),
		ff(r.GoroutinesMax, 0), ff(r.FDsMax, 0), ff(r.SoftnetDrops, 0), ff(s.LatePct(), 2),
		strconv.FormatBool(r.Valid), strings.ReplaceAll(r.Reason, ",", ";"), p["BLACKBOX_COMMIT"], p["ICMPENGINE_COMMIT"], p["MIX"],
	}
}

// WriteCSV writes one line per run.
func WriteCSV(w io.Writer, runs []RunResult) {
	fmt.Fprintln(w, strings.Join(csvHeader, ","))
	for _, r := range runs {
		fmt.Fprintln(w, strings.Join(r.csvLine(), ","))
	}
}

// WriteSummary writes a Markdown table of medians over the valid runs of
// each row and variant, in the order the runs were given. Profiled runs are
// left out.
func WriteSummary(w io.Writer, runs []RunResult) {
	type key struct{ row, variant string }
	var order []key
	groups := map[key][]RunResult{}
	for _, r := range runs {
		if r.Params["PROFILED"] == "1" {
			continue // profiling costs CPU: such a run is for its profiles only
		}
		k := key{r.Params["ROW"], r.Params["VARIANT"]}
		if _, ok := groups[k]; !ok {
			order = append(order, k)
		}
		groups[k] = append(groups[k], r)
	}
	fmt.Fprintln(w, "| row | variant | valid runs | live ok % | live p50 ms | live p99 ms | CPU µs/probe | RSS MB | fds max | note |")
	fmt.Fprintln(w, "|---|---|---|---|---|---|---|---|---|---|")
	for _, k := range order {
		var ok, p50, p99, cpu, rss, fds []float64
		note := ""
		all := groups[k]
		for _, r := range all {
			if !r.Valid {
				note = r.Reason
				continue
			}
			ok = append(ok, r.Summary.LiveSuccessPct())
			p50 = append(p50, r.Summary.LiveP50MS)
			p99 = append(p99, r.Summary.LiveP99MS)
			cpu = append(cpu, r.CPUUSPerProbe)
			rss = append(rss, r.RSSMB)
			fds = append(fds, r.FDsMax)
		}
		if len(ok) == 0 {
			fmt.Fprintf(w, "| %s | %s | 0 of %d | | | | | | | %s |\n", k.row, k.variant, len(all), note)
			continue
		}
		fmt.Fprintf(w, "| %s | %s | %d of %d | %s | %s | %s | %s | %s | %s | %s |\n", k.row, k.variant, len(ok), len(all),
			ff(median(ok), 2), ff(median(p50), 2), ff(median(p99), 1), ff(median(cpu), 0), ff(median(rss), 0), ff(median(fds), 0), note)
	}
}

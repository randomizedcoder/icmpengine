package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// Sample is one line of a bbcmp collect file: counters by name, "t" in Unix
// seconds.
type Sample map[string]float64

// readSamples reads a collect file. A missing file gives no samples.
func readSamples(path string) ([]Sample, error) {
	f, err := os.Open(path) //nolint:gosec // the operator's results directory
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []Sample
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4<<20)
	for sc.Scan() {
		var s Sample
		if err := json.Unmarshal(sc.Bytes(), &s); err != nil {
			continue // a line cut short when the collector was stopped
		}
		out = append(out, s)
	}
	return out, sc.Err()
}

// at returns the samples that bracket [t0, t1]: the last at or before t0
// and the first at or after t1.
func at(samples []Sample, t0, t1 float64) (Sample, Sample, bool) {
	var a, b Sample
	for _, s := range samples {
		if s["t"] <= t0 {
			a = s
		}
		if b == nil && s["t"] >= t1 {
			b = s
		}
	}
	return a, b, a != nil && b != nil
}

// delta is the rise of the sum of counters keys over the samples that
// bracket [t0, t1] (see at). It is not ok if the window is not covered, a
// key is missing, or a counter went down.
func delta(samples []Sample, t0, t1 float64, keys ...string) (float64, bool) {
	a, b, ok := at(samples, t0, t1)
	if !ok {
		return 0, false
	}
	var d float64
	for _, k := range keys {
		va, oka := a[k]
		vb, okb := b[k]
		if !oka || !okb || vb < va {
			return 0, false
		}
		d += vb - va
	}
	return d, true
}

// deltaMatching sums delta over every key of the last sample that match
// accepts. Keys it cannot compute are left out.
func deltaMatching(samples []Sample, t0, t1 float64, match func(string) bool) float64 {
	if len(samples) == 0 {
		return 0
	}
	var d float64
	for k := range samples[len(samples)-1] {
		if match(k) {
			if v, ok := delta(samples, t0, t1, k); ok {
				d += v
			}
		}
	}
	return d
}

// rate is delta per second of the samples' own span, which is up to a
// sample period wider than [t0, t1] on each side.
func rate(samples []Sample, t0, t1 float64, keys ...string) (float64, bool) {
	a, b, ok := at(samples, t0, t1)
	if !ok || b["t"] <= a["t"] {
		return 0, false
	}
	d, ok := delta(samples, t0, t1, keys...)
	return d / (b["t"] - a["t"]), ok
}

// maxIn is the largest value of key in the samples within [t0, t1].
func maxIn(samples []Sample, t0, t1 float64, key string) float64 {
	m := math.NaN()
	for _, s := range samples {
		if v, ok := s[key]; ok && s["t"] >= t0 && s["t"] <= t1 && (math.IsNaN(m) || v > m) {
			m = v
		}
	}
	return m
}

// softirqMaxPct is the busiest CPU's softirq share over [t0, t1], in percent.
func softirqMaxPct(samples []Sample, t0, t1 float64) float64 {
	a, b, ok := at(samples, t0, t1)
	if !ok || b["t"] <= a["t"] {
		return 0
	}
	var m float64
	for k, vb := range b {
		if !strings.HasPrefix(k, "cpu") || k == "cpu.softirq_s" || !strings.HasSuffix(k, ".softirq_s") {
			continue
		}
		if va, ok := a[k]; ok {
			m = max(m, 100*(vb-va)/(b["t"]-a["t"]))
		}
	}
	return m
}

// queueCheck reads the netem queues in a responder's samples: the keys
// "qdisc.<iface>.<handle>.qlen", ".limit" and ".drops". Every run makes new
// queues, so the counters start at 0.
func queueCheck(samples []Sample) QueueCheck {
	var c QueueCheck
	drops := map[string]float64{}
	for _, s := range samples {
		for k, qlen := range s {
			queue, ok := strings.CutSuffix(k, ".qlen")
			if !ok || !strings.HasPrefix(queue, "qdisc.") {
				continue
			}
			limit := s[queue+".limit"]
			if !c.Sampled || qlen*c.Limit > c.Peak*limit { // fuller than the fullest so far
				c.Peak, c.Limit = qlen, limit
			}
			c.Sampled = true
			drops[queue] = max(drops[queue], s[queue+".drops"])
		}
	}
	for _, d := range drops {
		c.Drops += d
	}
	return c
}

// clockCheck reads the clock rates sampled within [t0, t1].
func clockCheck(samples []Sample, t0, t1 float64) ClockCheck {
	var c ClockCheck
	for _, s := range samples {
		ppm, ok := s["clock.rate_ppm"]
		if !ok || s["t"] < t0 || s["t"] > t1 {
			continue
		}
		if !c.Sampled || math.Abs(ppm) > math.Abs(c.PPM) {
			c = ClockCheck{Sampled: true, PPM: ppm}
		}
	}
	return c
}

// netemOf says whether a run's settings ask for netem on the replies, and for
// it to lose some.
func netemOf(params map[string]string) (netem, loss bool) {
	set := func(k string) bool { return params[k] != "" && params[k] != "0" }
	if bands, ok := FindMix(params["MIX"]); ok {
		return true, slices.ContainsFunc(bands, func(b Band) bool { return b.LossPct > 0 })
	}
	loss = set("LOSS_PCT") || strings.Contains(params["NETEM"], "loss")
	return loss || set("DELAY_MS") || set("NETEM"), loss
}

// RunResult is one run directory, read and computed.
type RunResult struct {
	Dir     string
	Params  map[string]string
	Summary Summary
	Values  map[string]float64
	Valid   bool
	Reason  string
}

// readEnv reads KEY=VALUE lines; quoted values are unquoted.
func readEnv(path string) (map[string]string, error) {
	b, err := os.ReadFile(path) //nolint:gosec // the operator's results directory
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, line := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok || k == "" || strings.HasPrefix(k, "#") {
			continue
		}
		if u, err := strconv.Unquote(v); err == nil {
			v = u
		}
		out[k] = v
	}
	return out, nil
}

// loadRun reads one finished run directory.
func loadRun(dir string) (RunResult, error) {
	r := RunResult{Dir: dir, Values: map[string]float64{}}
	var err error
	if r.Params, err = readEnv(filepath.Join(dir, "params.env")); err != nil {
		return r, err
	}
	b, err := os.ReadFile(filepath.Join(dir, "summary.json")) //nolint:gosec // the operator's results directory
	if err != nil {
		return r, err
	}
	if err := json.Unmarshal(b, &r.Summary); err != nil {
		return r, fmt.Errorf("%s: summary: %w", dir, err)
	}
	eng, err := readSamples(filepath.Join(dir, "collect-engine.jsonl"))
	if err != nil {
		return r, err
	}
	s := r.Summary
	t0, t1 := s.WarmEndUnix, s.MeasEndUnix
	v := r.Values
	// CPU is a rate over the samples' span, packets a rate over the
	// measured time: their ratio is the CPU per packet.
	user, okU := rate(eng, t0, t1, "proc.utime_s")
	sys, okS := rate(eng, t0, t1, "proc.stime_s")
	check := Check{EngineSampled: okU && okS, Pings: s.Live.Pings + s.Dead.Pings}
	if b := s.BelowFloor; b != nil {
		v["below_floor_p50_us"], v["below_floor_max_us"] = b.P50, b.Max
	}
	netem, loss := netemOf(r.Params)
	// Runs from before the queues were sampled say nothing about them.
	check.Netem, check.Loss = netem && r.Params["QDISC_SAMPLED"] == "1", loss
	check.Clocks = r.Params["CLOCK_SAMPLED"] == "1"
	noteClock := func(c ClockCheck) ClockCheck {
		if c.Sampled {
			v["clock_ppm_max"] = max(v["clock_ppm_max"], math.Abs(c.PPM))
		}
		return c
	}
	check.EngineClock = noteClock(clockCheck(eng, t0, t1))
	if check.EngineSampled && s.SentPerS > 0 {
		v["cpu_us_per_packet"] = (user + sys) / s.SentPerS * 1e6
		v["cpu_user_pct"] = 100 * user / (user + sys)
		v["cpu_cores"] = user + sys
	}
	if gc, ok := rate(eng, t0, t1, "exp.ieload_gc_cpu_seconds_total"); ok && user+sys > 0 {
		v["gc_cpu_pct"] = 100 * gc / (user + sys)
	}
	v["heap_mb_max"] = maxIn(eng, t0, t1, "exp.ieload_heap_objects_bytes") / (1 << 20)
	v["goroutines_max"] = maxIn(eng, t0, t1, "exp.go_goroutines")
	v["sched_p99_us_max"] = maxIn(eng, t0, t1, "exp.ieload_sched_latency_p99_seconds") * 1e6
	v["sock_drops"] = deltaMatching(eng, t0, t1, func(k string) bool { return strings.HasSuffix(k, ".sock_drops") })
	v["engine_nic_drops"] = deltaMatching(eng, t0, t1, nicDropKey)
	// The kernel's own count of echo requests out and replies in: a check
	// on the runner's counts that does not depend on how Pings are split.
	if out, ok := rate(eng, t0, t1, "Icmp.OutEchos"); ok {
		out6, _ := rate(eng, t0, t1, "Icmp6OutEchos")
		v["kernel_out_per_s"] = out + out6
	}
	if in, ok := rate(eng, t0, t1, "Icmp.InEchoReps"); ok {
		in6, _ := rate(eng, t0, t1, "Icmp6InEchoReplies")
		v["kernel_in_per_s"] = in + in6
	}

	for _, h := range strings.Fields(r.Params["RESPONDERS"]) {
		rs, err := readSamples(filepath.Join(dir, "collect-"+h+".jsonl"))
		if err != nil {
			return r, err
		}
		rc := RespCheck{Host: h, Sampled: len(rs) >= 2}
		if rc.Sampled {
			first, last := rs[0]["t"], rs[len(rs)-1]["t"]
			rc.InEchos = deltaMatching(rs, first, last, func(k string) bool { return k == "Icmp.InEchos" || k == "Icmp6InEchos" })
			rc.OutEchoReps = deltaMatching(rs, first, last, func(k string) bool { return k == "Icmp.OutEchoReps" || k == "Icmp6OutEchoReplies" })
			rc.SendErrors = deltaMatching(rs, first, last, func(k string) bool { return k == "Icmp.OutErrors" || k == "Icmp6OutErrors" })
			v["resp_unanswered"] += rc.unanswered()
			rc.NICDrops = deltaMatching(rs, first, last, nicDropKey)
			rc.SoftirqMaxPct = softirqMaxPct(rs, t0, t1)
			rc.Clock = noteClock(clockCheck(rs, t0, t1))
			rc.Queue = queueCheck(rs)
			if rc.Queue.Sampled {
				v["netem_qlen_max"] = max(v["netem_qlen_max"], rc.Queue.Peak)
				v["netem_drops"] += rc.Queue.Drops
			}
		}
		v["resp_softirq_max_pct"] = max(v["resp_softirq_max_pct"], rc.SoftirqMaxPct)
		check.Responders = append(check.Responders, rc)
	}
	r.Valid, r.Reason = validate(check)
	return r, nil
}

func nicDropKey(k string) bool {
	return strings.HasPrefix(k, "nic.") && (strings.HasSuffix(k, ".rx_out_of_buffer") || strings.HasSuffix(k, ".rx_discards_phy"))
}

// loadRuns reads every run directory under root that has a "done" file.
func loadRuns(root string) ([]RunResult, error) {
	var dirs []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && d.Name() == "done" {
			dirs = append(dirs, filepath.Dir(p))
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(dirs)
	var out []RunResult
	var errs []error
	for _, d := range dirs {
		r, err := loadRun(d)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		out = append(out, r)
	}
	return out, errors.Join(errs...)
}

var csvParams = []string{"ROW", "RUN", "TARGETS", "COUNT", "INTERVAL_US", "PAYLOAD", "CPUS", "RECEIVERS", "BACKEND", "FAMILY", "PROFILED"}

var csvValues = []string{
	"kernel_out_per_s", "kernel_in_per_s", "cpu_us_per_packet", "cpu_cores", "cpu_user_pct", "gc_cpu_pct", "heap_mb_max", "goroutines_max",
	"sched_p99_us_max", "sock_drops", "engine_nic_drops", "resp_softirq_max_pct",
	"netem_qlen_max", "netem_drops", "below_floor_p50_us", "below_floor_max_us", "clock_ppm_max",
	"resp_unanswered",
}

func f2(v float64) string {
	if math.IsNaN(v) {
		return ""
	}
	return strconv.FormatFloat(v, 'f', 2, 64)
}

// WriteCSV writes one line per run.
func WriteCSV(w io.Writer, runs []RunResult) {
	head := append([]string{}, csvParams...)
	for i := range head {
		head[i] = strings.ToLower(head[i])
	}
	head = append(head, "offered_per_s", "sent_per_s", "ok_per_s", "live_success_pct", "rtt_p50_us", "rtt_p90_us", "rtt_p99_us", "rtt_p999_us",
		"impossible", "rejected", "late", "rd_p50_us", "rd_p99_us", "wd_p50_us", "wd_p99_us", "sockets_min", "sockets_max", "sockets_end", "sockets_changes", "icmp_errors", "out_of_order", "ping_errors")
	head = append(head, csvValues...)
	head = append(head, "close_s", "valid", "reason", "icmpengine_commit")
	fmt.Fprintln(w, strings.Join(head, ","))
	for _, r := range runs {
		s := r.Summary
		var f []string
		for _, p := range csvParams {
			f = append(f, r.Params[p])
		}
		f = append(f, f2(s.Offered), f2(s.SentPerS), f2(s.OKPerS), f2(s.LiveSuccessPct), f2(s.RTT.P50), f2(s.RTT.P90), f2(s.RTT.P99), f2(s.RTT.P999),
			strconv.FormatUint(s.Live.Impossible+s.Dead.Impossible, 10), strconv.FormatUint(s.RejectedReplies, 10), strconv.FormatUint(s.LateReplies, 10),
			f2(rdP50(s)), f2(rdP99(s)), f2(delayQ(s.WriteDelay, 50)), f2(delayQ(s.WriteDelay, 99)))
		if u := s.Sockets; u != nil {
			f = append(f, strconv.Itoa(u.Min), strconv.Itoa(u.Max), strconv.Itoa(u.End), strconv.Itoa(len(u.Changes)))
		} else {
			f = append(f, "", "", "", "")
		}
		f = append(f,
			strconv.FormatUint(s.Live.ICMPErrors+s.Dead.ICMPErrors, 10), strconv.FormatUint(s.Live.OutOfOrder, 10),
			strconv.FormatUint(s.Live.PingErrors+s.Dead.PingErrors, 10))
		for _, k := range csvValues {
			v, ok := r.Values[k]
			if !ok {
				v = math.NaN()
			}
			f = append(f, f2(v))
		}
		f = append(f, f2(s.CloseSeconds), strconv.FormatBool(r.Valid), strconv.Quote(r.Reason), r.Params["ICMPENGINE_COMMIT"])
		fmt.Fprintln(w, strings.Join(f, ","))
	}
}

// delayQ is a delay summary's p50 or p99, NaN without it.
func delayQ(d *DelaySummary, q int) float64 {
	switch {
	case d == nil:
		return math.NaN()
	case q == 50:
		return d.P50US
	}
	return d.P99US
}

// rdP50 and rdP99 are a run's read-delay quantiles, NaN without them.
func rdP50(s Summary) float64 {
	if s.ReadDelay == nil {
		return math.NaN()
	}
	return s.ReadDelay.P50US
}

func rdP99(s Summary) float64 {
	if s.ReadDelay == nil {
		return math.NaN()
	}
	return s.ReadDelay.P99US
}

// median is the median of v, ignoring NaNs; NaN if none is left.
func median(v []float64) float64 {
	v = slices.DeleteFunc(slices.Clone(v), math.IsNaN)
	if len(v) == 0 {
		return math.NaN()
	}
	c := v
	slices.Sort(c)
	if len(c)%2 == 1 {
		return c[len(c)/2]
	}
	return (c[len(c)/2-1] + c[len(c)/2]) / 2
}

// WriteSummary writes one line per row: medians over its valid runs that
// were not profiled.
func WriteSummary(w io.Writer, runs []RunResult) {
	fmt.Fprintln(w, "| row | runs (valid) | sent/s | ok/s | µs CPU/packet | CPU cores | RTT p50 µs | p99 µs | success % | impossible | rejected | late | read delay p50 µs | p99 µs | write delay p50 µs | p99 µs | sockets min | max | end | changes |")
	fmt.Fprintln(w, "|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|")
	byRow := map[string][]RunResult{}
	var order []string
	for _, r := range runs {
		if r.Params["PROFILED"] == "1" {
			continue
		}
		id := r.Params["ROW"]
		if _, ok := byRow[id]; !ok {
			order = append(order, id)
		}
		byRow[id] = append(byRow[id], r)
	}
	for _, id := range order {
		var sent, ok, cpu, cores, p50, p99, succ, imp, rej, late, rd50, rd99, wd50, wd99, sMin, sMax, sEnd, sChg []float64
		valid := 0
		for _, r := range byRow[id] {
			if !r.Valid {
				continue
			}
			valid++
			s := r.Summary
			sent, ok = append(sent, s.SentPerS), append(ok, s.OKPerS)
			cpu, cores = append(cpu, r.Values["cpu_us_per_packet"]), append(cores, r.Values["cpu_cores"])
			p50, p99, succ = append(p50, s.RTT.P50), append(p99, s.RTT.P99), append(succ, s.LiveSuccessPct)
			imp, rej = append(imp, float64(s.Live.Impossible+s.Dead.Impossible)), append(rej, float64(s.RejectedReplies))
			late = append(late, float64(s.LateReplies))
			rd50, rd99 = append(rd50, rdP50(s)), append(rd99, rdP99(s))
			wd50, wd99 = append(wd50, delayQ(s.WriteDelay, 50)), append(wd99, delayQ(s.WriteDelay, 99))
			if u := s.Sockets; u != nil {
				sMin, sMax = append(sMin, float64(u.Min)), append(sMax, float64(u.Max))
				sEnd, sChg = append(sEnd, float64(u.End)), append(sChg, float64(len(u.Changes)))
			}
		}
		fmt.Fprintf(w, "| %s | %d (%d) | %.0f | %.0f | %.2f | %.2f | %.0f | %.0f | %.2f | %.0f | %.0f | %.0f | %.0f | %.0f | %.0f | %.0f | %.0f | %.0f | %.0f | %.0f |\n", id, len(byRow[id]), valid,
			median(sent), median(ok), median(cpu), median(cores), median(p50), median(p99), median(succ), median(imp), median(rej), median(late),
			median(rd50), median(rd99), median(wd50), median(wd99),
			median(sMin), median(sMax), median(sEnd), median(sChg))
	}
}

func cmdReport(args []string) error {
	fs := flag.NewFlagSet("report", flag.ExitOnError)
	var (
		root    = fs.String("dir", "results", "directory holding run directories")
		csvPath = fs.String("csv", "", "write the CSV here; empty for standard output")
		mdPath  = fs.String("summary", "", "write the Markdown summary here; empty for none")
	)
	_ = fs.Parse(args)
	runs, loadErr := loadRuns(*root)
	w := os.Stdout
	if *csvPath != "" {
		f, err := os.Create(*csvPath)
		if err != nil {
			return err
		}
		defer f.Close()
		w = f
	}
	WriteCSV(w, runs)
	if *mdPath != "" {
		f, err := os.Create(*mdPath)
		if err != nil {
			return err
		}
		defer f.Close()
		WriteSummary(f, runs)
	}
	return loadErr
}

package main

import (
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Row is one line of the test matrix in docs/engine-load.md.
type Row struct {
	ID          string
	Description string
	Expected    string

	Targets    int     // number of targets
	Responders string  // "hp2" or "hp2+hp3": which responders the targets are split over
	Family     int     // 4, 6, or 46 (half IPv4, half IPv6)
	IntervalUS int     // interval between echo requests to one target; 0 for a closed loop
	Count      int     // echo requests per Ping call
	TimeoutMS  int     // per echo request
	TimeoutsMS []int   // instead of TimeoutMS: each Ping takes one of these at random
	LateOK     bool    // replies may come after the shortest timeout: that is what the row tests
	Payload    int     // ICMP payload bytes
	CPUs       int     // GOMAXPROCS of ieload
	Receivers  int     // receiver goroutines per family
	Backend    string  // expiry backend
	DelayMS    int     // netem delay on the replies
	JitterMS   int     // netem jitter
	LossPct    float64 // netem loss
	Netem      string  // more netem options, e.g. "duplicate 1%"
	Mix        string  // a mix of RTT bands instead of one delay; see FindMix
	DeadPct    int     // share of targets that never answer
	Special    string  // a change to the test bed for this row; see specials
	MeasureS   int     // measured time
}

// Prefixes of the targets. hp2 and hp3 each answer for their live ranges
// with a local route. Dead targets are routed to hp2, which drops them.
// Unreachable targets are local on hp2, where nft answers every echo
// request with an ICMP host unreachable.
const (
	liveHP2v4   = "10.20.0.0/16"
	liveHP2v6   = "fd20:20::/64"
	liveHP3v4   = "10.30.0.0/16"
	liveHP3v6   = "fd30:30::/64"
	deadV4      = "10.21.0.0/16"
	deadV6      = "fd21:21::/64"
	unreachV4   = "10.22.0.0/16"
	perPrefix   = 65536 // addresses used per prefix
	maxPingTime = 2 * time.Second

	// netemLimit is the packets a netem queue holds: NETEM_LIMIT in lib.sh. A
	// queue may fill to maxQueuePct of it; beyond that a run is not valid,
	// as the next packets could be dropped at the tail.
	netemLimit  = 100_000
	maxQueuePct = 90

	// perCoreRate and maxCores model the engine's closed-loop ceiling: on
	// 2026-12-23, hp1 (8 CPUs, origin/main 84c8cfa) answered about 50k
	// requests a second per core, and used no more than about 2.7 cores.
	perCoreRate = 50_000
	maxCores    = 3
)

// specials are the changes to the test bed that run.sh knows.
var specials = map[string]string{
	"":                "none",
	"rmem-small":      "net.core.rmem_default = 65536 on hp1, for the engine's sockets",
	"rmem-default":    "net.core.rmem_default = 212992 on hp1, as Linux has it",
	"unreach":         "targets in 10.22/16; hp2 answers with host unreachable, no ICMP rate limit",
	"unreach-limited": "as unreach, with the kernel's default ICMP rate limit",
	"responder-gone":  "hp2's local route removed for 30 s, 20 s into the measured time",
	"close":           "Engine.Close 30 s into the measured time",
	"burst":           "10 % of the targets all the time, the others in the middle third of the measured time",
	"burst-fast":      "as burst, but the others are on and off every 10 s",
	"cycles":          "10 % of the targets all the time, the others for BURST_ON_S of every BURST_ON_S + BURST_OFF_S seconds, CYCLES times",
}

var backends = map[string]bool{"dary": true, "heap": true, "pairing": true, "btree": true, "radix": true, "wheel": true}

// Band is one RTT class of a mix.
type Band struct {
	DelayMS  int
	JitterMS int // one standard deviation
	LossPct  float64
}

// FindMix returns the bands of a mix, lowest band first.
func FindMix(name string) ([]Band, bool) {
	switch name {
	case "internet":
		// 20 to 200 ms, jitter 15 % of the delay, 2 % of replies lost: the
		// mix of docs/blackbox-comparison.md.
		delays := [mixBands]int{20, 40, 60, 80, 100, 130, 160, 200}
		bands := make([]Band, 0, mixBands)
		for _, d := range delays {
			bands = append(bands, Band{DelayMS: d, JitterMS: d * 15 / 100, LossPct: 2})
		}
		return bands, true
	case "late":
		// One band in eight answers 50 ms late, after a 5 ms timeout: every
		// reply of that band arrives for a request that already timed out.
		bands := make([]Band, mixBands)
		bands[0] = Band{DelayMS: 50}
		return bands, true
	}
	return nil, false
}

// WriteMix writes one line per band for the scripts: band, delay in ms,
// jitter in ms, loss in percent.
func WriteMix(w io.Writer, bands []Band) {
	for i, b := range bands {
		fmt.Fprintf(w, "%d %d %d %g\n", i, b.DelayMS, b.JitterMS, b.LossPct)
	}
}

// floorFor is the shortest RTT a reply can have through a netem delay with
// jitter (one standard deviation): four standard deviations and half a
// millisecond below the delay. 0 means no floor.
func floorFor(delayMS, jitterMS int) time.Duration {
	f := time.Duration(delayMS)*time.Millisecond - 4*time.Duration(jitterMS)*time.Millisecond - 500*time.Microsecond
	return max(f, 0)
}

// impossible says whether an RTT is shorter than any real reply could be. A
// reply matched to the wrong request, such as a late reply to an earlier
// request with the same sequence number, can show up this way.
func impossible(rtt, floor time.Duration) bool {
	return floor > 0 && rtt < floor
}

// Floors returns the RTT floor of each band.
func (r Row) Floors() [mixBands]time.Duration {
	var f [mixBands]time.Duration
	if bands, ok := FindMix(r.Mix); ok {
		for i, b := range bands {
			f[i] = floorFor(b.DelayMS, b.JitterMS)
		}
		return f
	}
	for i := range f {
		f[i] = floorFor(r.DelayMS, r.JitterMS)
	}
	return f
}

// LivePrefixes are the prefixes the live targets come from.
func (r Row) LivePrefixes() []string {
	if strings.HasPrefix(r.Special, "unreach") {
		return []string{unreachV4}
	}
	var out []string
	for _, h := range strings.Split(r.Responders, "+") {
		v4, v6 := liveHP2v4, liveHP2v6
		if h == "hp3" {
			v4, v6 = liveHP3v4, liveHP3v6
		}
		if r.Family != 6 {
			out = append(out, v4)
		}
		if r.Family != 4 {
			out = append(out, v6)
		}
	}
	return out
}

// DeadPrefix is the prefix of the dead targets.
func (r Row) DeadPrefix() string {
	if r.Family == 6 {
		return deadV6
	}
	return deadV4
}

// timeouts are the timeouts a Ping can get, in milliseconds.
func (r Row) timeouts() []int {
	if len(r.TimeoutsMS) > 0 {
		return r.TimeoutsMS
	}
	return []int{r.TimeoutMS}
}

// slowestDelay is the longest netem delay of the row, before jitter.
func (r Row) slowestDelay() int {
	slow := r.DelayMS
	if bands, ok := FindMix(r.Mix); ok {
		for _, b := range bands {
			slow = max(slow, b.DelayMS)
		}
	}
	return slow
}

// hasNetem says whether the replies go through a netem queue.
func (r Row) hasNetem() bool {
	return r.DelayMS > 0 || r.LossPct > 0 || r.Netem != "" || r.Mix != ""
}

// slowestRTT is an upper bound of the RTT of a live target.
func (r Row) slowestRTT() time.Duration {
	slow := time.Duration(r.DelayMS+2*r.JitterMS) * time.Millisecond
	if bands, ok := FindMix(r.Mix); ok {
		for _, b := range bands {
			slow = max(slow, time.Duration(b.DelayMS+2*b.JitterMS)*time.Millisecond)
		}
	}
	return max(slow, 200*time.Microsecond)
}

// pingTime estimates how long one Ping call takes, for its slowest target:
// a dead target waits out every timeout; a live one waits the interval or
// the RTT, plus the timeout for each lost reply.
func (r Row) pingTime() time.Duration { return r.pingTimeOf(r.Count) }

// pingTimeOf is pingTime for a Ping of count echo requests.
func (r Row) pingTimeOf(count int) time.Duration {
	interval := time.Duration(r.IntervalUS) * time.Microsecond
	timeout := time.Duration(slices.Max(r.timeouts())) * time.Millisecond
	loss := r.LossPct
	if bands, ok := FindMix(r.Mix); ok {
		for _, b := range bands {
			loss = max(loss, b.LossPct)
		}
	}
	perPacket := max(interval, min(r.slowestRTT(), timeout)) + time.Duration(loss/100*float64(timeout))
	if r.DeadPct > 0 || strings.HasPrefix(r.Special, "unreach") || r.Special == "responder-gone" {
		perPacket = max(interval, timeout)
	}
	if r.IntervalUS == 0 {
		// Closed loop: every target has one request out, so each waits its
		// turn behind all the others at the engine's ceiling.
		perPacket = max(perPacket, time.Duration(r.Targets)*time.Second/time.Duration(ceiling(r.CPUs)))
	}
	return time.Duration(count) * perPacket
}

// ceiling is the closed-loop rate the engine is expected to reach on cpus
// CPUs, in requests a second.
func ceiling(cpus int) int { return perCoreRate * min(cpus, maxCores) }

// closedCount is the largest count, up to 100, whose Pings to targets
// finish within maxPingTime in a closed loop on cpus CPUs.
func closedCount(targets, cpus int) int {
	return max(1, min(100, int(maxPingTime/time.Second)*ceiling(cpus)/targets))
}

// Validate checks the row's values. Results are counted per Ping call when
// it returns, so a Ping must be short against the measured time.
func (r Row) Validate() error {
	var errs []error
	bad := func(format string, a ...any) { errs = append(errs, fmt.Errorf(r.ID+": "+format, a...)) }
	if r.ID == "" || strings.ContainsAny(r.ID, " /") {
		bad("id %q is empty or has a space or slash", r.ID)
	}
	if r.Responders != "hp2" && r.Responders != "hp2+hp3" {
		bad("responders %q, want hp2 or hp2+hp3", r.Responders)
	}
	if r.Family != 4 && r.Family != 6 && r.Family != 46 {
		bad("family %d, want 4, 6 or 46", r.Family)
	}
	if r.Targets < 1 || r.Targets > perPrefix*len(r.LivePrefixes()) {
		bad("%d targets, want 1 to %d", r.Targets, perPrefix*len(r.LivePrefixes()))
	}
	if r.Count < 1 || r.Count > 65535 {
		bad("count %d, want 1 to 65535", r.Count)
	}
	if r.IntervalUS < 0 || slices.Min(r.timeouts()) < 1 || r.Payload < 0 || r.Payload > 65500 {
		bad("interval %d us, timeouts %v ms or payload %d out of range", r.IntervalUS, r.timeouts(), r.Payload)
	}
	if r.TimeoutMS != 0 && len(r.TimeoutsMS) > 0 {
		bad("both one timeout (%d ms) and several (%v)", r.TimeoutMS, r.TimeoutsMS)
	}
	if d := r.slowestDelay(); d > 0 && !r.LateOK && slices.Min(r.timeouts()) <= d {
		bad("timeout %d ms is not above the delay, %d ms, and the row does not say it wants late replies", slices.Min(r.timeouts()), d)
	}
	if hosts := strings.Count(r.Responders, "+") + 1; r.hasNetem() && 100*r.Targets >= maxQueuePct*netemLimit*hosts {
		// A target has one request out at a time, so its host's queue holds
		// no more replies than targets (unless they are late or duplicated).
		bad("%d targets per responder can fill its netem queue of %d", r.Targets/hosts, netemLimit)
	}
	if r.CPUs < 1 || r.Receivers < 1 || r.MeasureS < 10 {
		bad("cpus %d, receivers %d, measure %d s: want 1, 1, 10 at least", r.CPUs, r.Receivers, r.MeasureS)
	}
	if !backends[r.Backend] {
		bad("unknown backend %q", r.Backend)
	}
	if _, ok := specials[r.Special]; !ok {
		bad("unknown special %q", r.Special)
	}
	if r.Mix != "" {
		if _, ok := FindMix(r.Mix); !ok {
			bad("unknown mix %q", r.Mix)
		}
		if r.DelayMS != 0 || r.JitterMS != 0 || r.LossPct != 0 {
			bad("mix with its own delay, jitter or loss")
		}
	}
	if r.DeadPct < 0 || r.DeadPct > 100 {
		bad("dead share %d %%", r.DeadPct)
	}
	if strings.Contains(r.Netem, "reorder") && r.DelayMS == 0 {
		bad("netem reorder needs a delay")
	}
	if pt := r.pingTime(); pt > maxPingTime {
		bad("one Ping takes about %s, more than %s: lower the count", pt, maxPingTime)
	}
	return errors.Join(errs...)
}

// WriteEnv writes the row as shell assignments for run.sh.
func (r Row) WriteEnv(w io.Writer) {
	q := strconv.Quote
	fmt.Fprintf(w, "ROW=%s\nTARGETS=%d\nRESPONDERS=%s\nFAMILY=%d\nINTERVAL_US=%d\nCOUNT=%d\nTIMEOUT_MS=%d\n",
		q(r.ID), r.Targets, q(strings.ReplaceAll(r.Responders, "+", " ")), r.Family, r.IntervalUS, r.Count, r.TimeoutMS)
	each := make([]string, len(r.TimeoutsMS))
	for i, ms := range r.TimeoutsMS {
		each[i] = strconv.Itoa(ms) + "ms"
	}
	fmt.Fprintf(w, "TIMEOUTS=%s\n", q(strings.Join(each, ",")))
	fmt.Fprintf(w, "PAYLOAD=%d\nCPUS=%d\nRECEIVERS=%d\nBACKEND=%s\nDELAY_MS=%d\nJITTER_MS=%d\nLOSS_PCT=%g\n",
		r.Payload, r.CPUs, r.Receivers, q(r.Backend), r.DelayMS, r.JitterMS, r.LossPct)
	fmt.Fprintf(w, "NETEM=%s\nMIX=%s\nDEAD_PCT=%d\nSPECIAL=%s\nMEASURE_S=%d\nLIVE=%s\nDEAD=%s\n",
		q(r.Netem), q(r.Mix), r.DeadPct, q(r.Special), r.MeasureS, q(strings.Join(r.LivePrefixes(), ",")), q(r.DeadPrefix()))
}

// WriteMarkdown writes the matrix as a table.
func WriteMarkdown(w io.Writer, rows []Row) {
	fmt.Fprintln(w, "| id | description | expected |")
	fmt.Fprintln(w, "|---|---|---|")
	for _, r := range rows {
		fmt.Fprintf(w, "| %s | %s | %s |\n", r.ID, r.Description, r.Expected)
	}
}

// FindRow returns the row with this id.
func FindRow(id string) (Row, bool) {
	for _, r := range Matrix() {
		if r.ID == id {
			return r, true
		}
	}
	return Row{}, false
}

// base is the base case; every row changes one thing from it.
func base(id, description, expected string) Row {
	return Row{
		ID: id, Description: description, Expected: expected,
		Targets: 1000, Responders: "hp2", Family: 4, Count: 100, TimeoutMS: 100,
		Payload: 56, CPUs: 8, Receivers: 2, Backend: "dary", MeasureS: 60,
	}
}

func with(r Row, f func(*Row)) Row {
	f(&r)
	return r
}

func kName(n int) string {
	if n >= 1000 {
		return strconv.Itoa(n/1000) + "k"
	}
	return strconv.Itoa(n)
}

// Matrix returns every row. Sweeps are expanded into one row per value.
func Matrix() []Row {
	var rows []Row
	add := func(r Row) { rows = append(rows, r) }

	// A: ceilings, closed loop.
	for _, n := range []int{1, 10, 100, 1000, 10000, 65536} {
		add(with(base("A1-"+kName(n), "concurrency sweep, closed loop, "+kName(n)+" targets",
			"rate rises, then flattens when hp1 runs out of CPU; RTT p99 grows past that point"),
			func(r *Row) { r.Targets, r.Count = n, closedCount(n, r.CPUs) }))
	}
	for _, c := range []int{1, 2, 4, 8} {
		add(with(base(fmt.Sprintf("A2-%dcpu", c), fmt.Sprintf("CPU scaling: GOMAXPROCS %d", c),
			"less than linear: one socket and one lock per family"),
			func(r *Row) { r.CPUs = c }))
	}
	for _, n := range []int{1, 2, 4, 8} {
		add(with(base(fmt.Sprintf("A3-r%d", n), fmt.Sprintf("%d receivers per family", n),
			"no gain past 2: the receivers share one socket"),
			func(r *Row) { r.Receivers = n }))
	}
	for _, b := range []string{"dary", "heap", "pairing", "btree"} {
		add(with(base("A4-"+b, "expiry backend "+b, "within 5 % of each other"),
			func(r *Row) { r.Backend = b }))
	}
	for _, c := range []int{1, 10, 1000} {
		add(with(base(fmt.Sprintf("A5-c%d", c), fmt.Sprintf("%d echo requests per Ping, 100 targets", c),
			"count 1 costs several times more per packet; allocations and GC are per Ping"),
			func(r *Row) { r.Targets, r.Count = 100, c }))
	}

	// B: fixed rate, open loop. 10,000 targets; the interval sets the rate.
	for _, rate := range []int{50000, 100000, 200000, 400000} {
		interval := 10000 * 1000000 / rate // us
		add(with(base("B1-"+kName(rate), "open loop at "+kName(rate)+" echo requests per second",
			"CPU per packet flat until near the ceiling; RTT p99 within 50 us of A1-1 below half the CPU"),
			func(r *Row) {
				r.Targets, r.IntervalUS, r.Count = 10000, interval, int(maxPingTime/time.Microsecond)/interval
			}))
	}

	// C: payload.
	for _, p := range []int{56, 1400, 8972} {
		exp := "more bytes per packet, fewer packets"
		if p == 8972 {
			exp = "about 340k requests a second fill 25 Gb/s; replies verified though only 200 bytes are read; 0 rejected"
		}
		add(with(base(fmt.Sprintf("C1-%d", p), fmt.Sprintf("payload %d bytes", p), exp),
			func(r *Row) { r.Payload = p }))
	}

	// D: links and families.
	add(with(base("D1", "targets split over hp2 and hp3", "as A1-1k if hp1 is the limit"),
		func(r *Row) { r.Responders = "hp2+hp3" }))
	add(with(base("D2", "IPv6", "within 10 % of the base case"),
		func(r *Row) { r.Family = 6 }))
	add(with(base("D3", "dual stack: half IPv4, half IPv6", "more than A1-1k if the one socket per family is a limit"),
		func(r *Row) { r.Family = 46 }))

	// E: many requests in flight.
	// E1 is open loop: in a closed loop the engine's ceiling, not the delay,
	// sets how many requests are out. At 100k a second, delay × rate are in
	// flight.
	for _, d := range []struct{ ms, timeout int }{{1, 100}, {20, 100}, {100, 500}} {
		add(with(base(fmt.Sprintf("E1-%dms", d.ms), fmt.Sprintf("%d ms delay, 10k targets every 100 ms (100k a second)", d.ms),
			fmt.Sprintf("about %d in flight; rate and CPU per packet as with no delay", d.ms*100)),
			func(r *Row) {
				r.Targets, r.IntervalUS, r.DelayMS, r.TimeoutMS, r.Count = 10000, 100000, d.ms, d.timeout, 20
			}))
	}
	add(with(base("E2", "internet mix, 10k targets", "98 % success; RTT right in every band"),
		func(r *Row) { r.Targets, r.Mix, r.TimeoutMS, r.Count = 10000, "internet", 500, 6 }))
	add(with(base("E3", "10 % dead targets", "dead requests time out on time; live ones unaffected"),
		func(r *Row) { r.DeadPct, r.Count = 10, 20 }))

	// F: correctness under load.
	// F1 and F2 are open loop, below the ceiling, so that only band 0 is late.
	add(with(base("F1", "late replies, sequence numbers wrapping: 5 ms timeout, 1 in 8 targets 50 ms away, 50k a second",
		"band 0 all timeouts; bands 1 to 7 all replies; no RTT above 5 ms; 0 impossible RTTs"),
		func(r *Row) {
			r.Targets, r.Mix, r.TimeoutMS, r.LateOK, r.IntervalUS, r.Count = 10000, "late", 5, true, 200000, 10
		}))
	add(with(base("F1-sat", "as F1, closed loop: past the ceiling, replies wait in the socket queue longer than the timeout",
		"replies read after the timeout counted in LateReplies, not as successes; no RTT above 5 ms"),
		func(r *Row) {
			r.Targets, r.Mix, r.TimeoutMS, r.LateOK, r.Count = 10000, "late", 5, true, closedCount(10000, r.CPUs)
		}))
	add(with(base("F2", "as F1 with payload 0, so no nonce", "as F1: late replies are not matched to newer requests"),
		func(r *Row) {
			r.Targets, r.Mix, r.TimeoutMS, r.LateOK, r.IntervalUS, r.Count, r.Payload = 10000, "late", 5, true, 200000, 10, 0
		}))
	add(with(base("F3", "1 % of replies duplicated", "successes never above requests sent"),
		func(r *Row) { r.Netem = "duplicate 1%" }))
	add(with(base("F4", "25 % of replies reordered", "100 % success; out-of-order counted"),
		func(r *Row) { r.DelayMS, r.Netem = 1, "reorder 25% 50%" }))
	add(with(base("F5", "small socket receive buffer", "socket drops on hp1 match the extra failures; no stall"),
		func(r *Row) { r.Targets, r.Special, r.Count = 10000, "rmem-small", closedCount(10000, r.CPUs) }))
	add(with(base("F6", "ICMP unreachable for every request, no rate limit", "every request fails at once with an Unreachable error"),
		func(r *Row) { r.Special, r.Count = "unreach", 20 }))
	add(with(base("F7", "as F6 with the default ICMP rate limit", "about 1 a second fails at once; the rest at the timeout"),
		func(r *Row) { r.Special, r.Count = "unreach-limited", 20 }))
	add(with(base("F8", "responder gone for 30 s", "failures only in that window; memory back to its level before"),
		func(r *Row) { r.Special, r.Count, r.MeasureS = "responder-gone", 20, 90 }))
	add(with(base("F9", "Close at full load", "Close returns within the read deadline; no goroutines left"),
		func(r *Row) { r.Special = "close" }))

	// G: soak.
	add(with(base("G1", "soak: internet mix, 100k targets over hp2 and hp3, 200k a second, 1 hour",
		"flat heap, goroutines and descriptors; 0 impossible RTTs"),
		func(r *Row) {
			r.Targets, r.Responders, r.Mix, r.IntervalUS, r.TimeoutMS, r.Count, r.MeasureS = 100000, "hp2+hp3", "internet", 500000, 500, 3, 3600
		}))

	// S: a load that changes, open loop, for an engine that adapts. The burst is
	// more than one socket can send, and 4 can.
	add(with(base("S1", "10 % of 10k targets every 40 ms (25k a second), all of them for the middle 30 of 90 s (250k a second)",
		"adaptive sockets grow within 2 s of the burst and shrink after it"),
		func(r *Row) {
			r.Targets, r.IntervalUS, r.Count, r.Special, r.MeasureS = 10000, 40000, 12, "burst", 90
		}))
	add(with(base("S2", "as S1, but the other targets are off and on every 10 s",
		"at most 2 changes of the number of sockets for each start and end of a burst"),
		func(r *Row) {
			r.Targets, r.IntervalUS, r.Count, r.Special, r.MeasureS = 10000, 40000, 12, "burst-fast", 90
		}))
	add(with(base("S3", "as S1, in cycles of a burst and the light load: BURST_ON_S, BURST_OFF_S, CYCLES (60 s, 60 s, 3)",
		"sockets grow and shrink in each cycle; `ieload cycles` has the rules"),
		func(r *Row) {
			r.Targets, r.IntervalUS, r.Count, r.Special, r.MeasureS = 10000, 40000, 12, "cycles", 360
		}))

	// H: tens of thousands of requests in flight, with replies out of order.
	// Three separate knobs for the tracker of outstanding requests: delay ×
	// rate is how many it holds, jitter takes them out in another order than
	// they expire, and mixed timeouts put them in out of order too. Open loop
	// at 100k a second, below the ceiling, so that CPU per packet compares.
	// Jitter stops at 40 ms: four standard deviations must stay above 0 for
	// the RTT floor to mean anything.
	mixed := []int{500, 1000, 2000, 5000, 10000}
	h := func(id, description, expected string, f func(*Row)) {
		add(with(base(id, description, expected), func(r *Row) {
			r.Targets, r.Responders, r.IntervalUS, r.TimeoutMS = 50000, "hp2+hp3", 500000, 1000
			f(r)
			r.Count = min(4, int(maxPingTime/r.pingTimeOf(1)))
		}))
	}
	h("H0", "100k a second, 50k targets over hp2 and hp3, no delay", "the control: few in flight",
		func(*Row) {})
	for _, ms := range []int{50, 200} {
		h(fmt.Sprintf("H1-%d", ms), fmt.Sprintf("as H0, replies %d ms late", ms),
			fmt.Sprintf("about %d in flight; CPU per packet less than 10 %% above H0", ms*100),
			func(r *Row) { r.DelayMS = ms })
	}
	for _, ms := range []int{20, 40} {
		h(fmt.Sprintf("H2-%d", ms), fmt.Sprintf("as H1-200, with %d ms of jitter", ms),
			"about 20000 in flight, answered out of order; CPU per packet as H1-200",
			func(r *Row) { r.DelayMS, r.JitterMS = 200, ms })
	}
	h("H3", "as H2-40, timeout 0.5, 1, 2, 5 or 10 s at random", "requests go into the tracker out of order too; btree loses more than dary",
		func(r *Row) { r.DelayMS, r.JitterMS, r.TimeoutMS, r.TimeoutsMS = 200, 40, 0, mixed })
	h("H4", "as H2-40 with a timeout of 200 ms", "half the replies late: 50 % success, no RTT above 200 ms, none impossible",
		func(r *Row) { r.DelayMS, r.JitterMS, r.TimeoutMS, r.LateOK = 200, 40, 200, true })
	h("H5", "as H0 with the internet mix, timeout 0.5, 1 or 2 s at random", "98 % success; RTT right in every band",
		func(r *Row) { r.Mix, r.TimeoutMS, r.TimeoutsMS = "internet", 0, []int{500, 1000, 2000} })
	add(with(base("H6", "as H3 in a closed loop with 60k targets", "the ceiling with up to 60000 in flight"),
		func(r *Row) {
			r.Targets, r.Responders, r.DelayMS, r.JitterMS, r.TimeoutMS, r.TimeoutsMS = 60000, "hp2+hp3", 200, 40, 0, mixed
			r.Count = closedCount(60000, r.CPUs)
		}))
	return rows
}

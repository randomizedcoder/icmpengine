package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"sync"
	"time"
)

// lateThreshold is how far behind its schedule a request may start before it
// counts as late. Late requests mean the driver, not the exporter, was slow.
const lateThreshold = 10 * time.Millisecond

const (
	metricSuccess  = "probe_success"
	metricDuration = "probe_duration_seconds"
	metricRTT      = `probe_icmp_duration_seconds{phase="rtt"}`
)

var wantedMetrics = map[string]bool{metricSuccess: true, metricDuration: true, metricRTT: true}

// DriveConfig describes one open-loop run.
type DriveConfig struct {
	BaseURL  string        // exporter address, e.g. http://10.10.13.1:9115
	Module   string        // blackbox module name
	Targets  []Target      // probed in order, once per Interval
	Interval time.Duration // scrape interval
	Warmup   time.Duration // requests scheduled in this time are not counted
	Measure  time.Duration // measured time after the warm-up
	Timeout  time.Duration // scrape timeout sent to the exporter
	Log      io.Writer     // one CSV line per request; nil for none
	Client   *http.Client  // nil for a client built by newClient
}

// result is the outcome of one request.
type result struct {
	due      time.Duration // scheduled start, from the start of the run
	late     time.Duration // actual start minus scheduled start
	latency  time.Duration
	target   int    // index into Targets
	status   int    // HTTP status, 0 if the request failed
	errKind  string // "", "timeout", "connect" or "other"
	success  bool   // probe_success == 1
	probeDur float64
	rtt      float64
	hasRTT   bool
}

// Summary is what one run produced, over the measured time only.
type Summary struct {
	StartUnix float64 `json:"start_unix"` // start of the measured time
	EndUnix   float64 `json:"end_unix"`

	Requests     int `json:"requests"`
	LiveRequests int `json:"live_requests"`
	DeadRequests int `json:"dead_requests"`
	LiveSuccess  int `json:"live_success"`
	DeadSuccess  int `json:"dead_success"`

	HTTPErrors map[string]int `json:"http_errors"` // by kind, and "status_NNN"

	Late      int     `json:"late"` // started more than lateThreshold behind schedule
	MaxLateMS float64 `json:"max_late_ms"`

	HTTPP50MS  float64 `json:"http_p50_ms"`
	HTTPP99MS  float64 `json:"http_p99_ms"`
	HTTPP999MS float64 `json:"http_p999_ms"`
	HTTPMaxMS  float64 `json:"http_max_ms"`

	// Latency of requests for live targets only: dead targets take the
	// whole timeout by design and would hide everything else.
	LiveP50MS  float64 `json:"live_http_p50_ms"`
	LiveP99MS  float64 `json:"live_http_p99_ms"`
	LiveP999MS float64 `json:"live_http_p999_ms"`

	RTTP50MS float64 `json:"rtt_p50_ms"` // probe_icmp_duration_seconds{phase="rtt"} of successful probes
	RTTP99MS float64 `json:"rtt_p99_ms"`

	DeadDurP50S float64 `json:"dead_probe_duration_p50_s"` // probe_duration_seconds of dead targets

	Bands []BandSummary `json:"bands"` // live targets by band of a mix, see bandOf
}

// BandSummary is the outcome for the live targets of one band.
type BandSummary struct {
	Band     int     `json:"band"`
	Requests int     `json:"requests"`
	Success  int     `json:"success"`
	RTTP50MS float64 `json:"rtt_p50_ms"`
	RTTP99MS float64 `json:"rtt_p99_ms"`
}

// SuccessPct is the share of the band's probes that succeeded.
func (b BandSummary) SuccessPct() float64 {
	if b.Requests == 0 {
		return 0
	}
	return 100 * float64(b.Success) / float64(b.Requests)
}

// LiveSuccessPct is the share of live-target probes that succeeded.
func (s Summary) LiveSuccessPct() float64 {
	if s.LiveRequests == 0 {
		return 100
	}
	return 100 * float64(s.LiveSuccess) / float64(s.LiveRequests)
}

// LatePct is the share of requests that started late.
func (s Summary) LatePct() float64 {
	if s.Requests == 0 {
		return 0
	}
	return 100 * float64(s.Late) / float64(s.Requests)
}

// newClient returns an HTTP client that, like Prometheus, keeps connections
// alive and puts no limit on how many are open.
func newClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout + time.Second,
		Transport: &http.Transport{
			DialContext:         (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
			MaxIdleConns:        0,
			MaxIdleConnsPerHost: 1 << 20,
			IdleConnTimeout:     5 * time.Minute,
		},
	}
}

// Drive runs the schedule and returns the summary. Requests start at fixed
// times whether or not earlier ones have finished (open loop). It returns
// early, with what it has, when ctx is cancelled.
func Drive(ctx context.Context, cfg DriveConfig) (Summary, error) {
	if len(cfg.Targets) == 0 {
		return Summary{}, errors.New("no targets")
	}
	if cfg.Interval <= 0 || cfg.Measure <= 0 || cfg.Timeout <= 0 || cfg.Warmup < 0 {
		return Summary{}, errors.New("interval, measure and timeout must be positive")
	}
	client := cfg.Client
	if client == nil {
		client = newClient(cfg.Timeout)
	}
	step := cfg.Interval / time.Duration(len(cfg.Targets))
	if step <= 0 {
		return Summary{}, fmt.Errorf("interval %s is too short for %d targets", cfg.Interval, len(cfg.Targets))
	}
	total := cfg.Warmup + cfg.Measure
	timeoutHeader := strconv.FormatFloat(cfg.Timeout.Seconds(), 'f', -1, 64)

	results := make(chan result, 4096)
	var agg aggregator
	agg.cfg = &cfg
	aggDone := make(chan struct{})
	go func() {
		defer close(aggDone)
		for r := range results {
			agg.add(r)
		}
	}()

	var wg sync.WaitGroup
	t0 := time.Now()
dispatch:
	for k := 0; ; k++ {
		due := time.Duration(k) * step
		if due >= total {
			break
		}
		if wait := due - time.Since(t0); wait > 0 {
			select {
			case <-ctx.Done():
				break dispatch
			case <-time.After(wait):
			}
		} else if ctx.Err() != nil {
			break
		}
		idx := k % len(cfg.Targets)
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := probe(ctx, client, &cfg, idx, timeoutHeader, t0, due)
			results <- r
		}()
	}
	wg.Wait()
	close(results)
	<-aggDone

	s := agg.summary()
	start := t0.Add(cfg.Warmup)
	s.StartUnix = float64(start.UnixNano()) / 1e9
	s.EndUnix = float64(t0.Add(total).UnixNano()) / 1e9
	return s, ctx.Err()
}

func probe(ctx context.Context, client *http.Client, cfg *DriveConfig, idx int, timeoutHeader string, t0 time.Time, due time.Duration) result {
	r := result{due: due, target: idx}
	u := cfg.BaseURL + "/probe?module=" + url.QueryEscape(cfg.Module) + "&target=" + url.QueryEscape(cfg.Targets[idx].Addr)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		r.errKind = "other"
		return r
	}
	req.Header.Set("X-Prometheus-Scrape-Timeout-Seconds", timeoutHeader)

	start := time.Now()
	r.late = start.Sub(t0) - due
	resp, err := client.Do(req)
	if err != nil {
		r.latency = time.Since(start)
		r.errKind = classify(err)
		return r
	}
	m := parseProm(resp.Body, wantedMetrics)
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	r.latency = time.Since(start)
	r.status = resp.StatusCode
	r.success = m[metricSuccess] == 1
	r.probeDur = m[metricDuration]
	r.rtt, r.hasRTT = m[metricRTT]
	return r
}

func classify(err error) string {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "timeout"
	}
	var oe *net.OpError
	if errors.As(err, &oe) && oe.Op == "dial" {
		return "connect"
	}
	return "other"
}

// aggregator collects results. It is used from one goroutine.
type aggregator struct {
	cfg      *DriveConfig
	s        Summary
	all      []float64 // HTTP latency, ms
	live     []float64
	rtt      []float64 // ms
	deadDur  []float64 // s
	bands    [mixBands]bandAgg
	maxLate  time.Duration
	wroteHdr bool
}

// bandAgg collects the results of the live targets of one band.
type bandAgg struct {
	requests, success int
	rtt               []float64 // ms
}

func (a *aggregator) add(r result) {
	if w := a.cfg.Log; w != nil {
		if !a.wroteHdr {
			fmt.Fprintln(w, "due_ms,target,dead,status,err,latency_us,late_us,success,probe_duration_s,rtt_s")
			a.wroteHdr = true
		}
		fmt.Fprintf(w, "%d,%d,%t,%d,%s,%d,%d,%t,%g,%g\n", r.due.Milliseconds(), r.target,
			a.cfg.Targets[r.target].Dead, r.status, r.errKind, r.latency.Microseconds(), r.late.Microseconds(),
			r.success, r.probeDur, r.rtt)
	}
	if r.due < a.cfg.Warmup {
		return
	}
	s := &a.s
	if s.HTTPErrors == nil {
		s.HTTPErrors = map[string]int{}
	}
	s.Requests++
	dead := a.cfg.Targets[r.target].Dead
	band := &a.bands[a.cfg.Targets[r.target].Band&(mixBands-1)]
	if dead {
		s.DeadRequests++
	} else {
		s.LiveRequests++
		band.requests++
	}
	if r.late > lateThreshold {
		s.Late++
	}
	if r.late > a.maxLate {
		a.maxLate = r.late
	}
	ms := float64(r.latency) / float64(time.Millisecond)
	a.all = append(a.all, ms)
	if !dead {
		a.live = append(a.live, ms)
	}
	switch {
	case r.errKind != "":
		s.HTTPErrors[r.errKind]++
		return
	case r.status != http.StatusOK:
		s.HTTPErrors["status_"+strconv.Itoa(r.status)]++
		return
	}
	if dead {
		a.deadDur = append(a.deadDur, r.probeDur)
		if r.success {
			s.DeadSuccess++
		}
		return
	}
	if r.success {
		s.LiveSuccess++
		band.success++
		if r.hasRTT {
			a.rtt = append(a.rtt, r.rtt*1000)
			band.rtt = append(band.rtt, r.rtt*1000)
		}
	}
}

func (a *aggregator) summary() Summary {
	s := a.s
	if s.HTTPErrors == nil {
		s.HTTPErrors = map[string]int{}
	}
	for _, v := range [][]float64{a.all, a.live, a.rtt, a.deadDur} {
		sort.Float64s(v)
	}
	s.MaxLateMS = float64(a.maxLate) / float64(time.Millisecond)
	s.HTTPP50MS, s.HTTPP99MS, s.HTTPP999MS = pctOrNone(a.all, 50), pctOrNone(a.all, 99), pctOrNone(a.all, 99.9)
	s.HTTPMaxMS = pctOrNone(a.all, 100)
	s.LiveP50MS, s.LiveP99MS, s.LiveP999MS = pctOrNone(a.live, 50), pctOrNone(a.live, 99), pctOrNone(a.live, 99.9)
	s.RTTP50MS, s.RTTP99MS = pctOrNone(a.rtt, 50), pctOrNone(a.rtt, 99)
	s.DeadDurP50S = pctOrNone(a.deadDur, 50)
	s.Bands = make([]BandSummary, 0, mixBands)
	for i := range a.bands {
		b := &a.bands[i]
		sort.Float64s(b.rtt)
		s.Bands = append(s.Bands, BandSummary{
			Band: i, Requests: b.requests, Success: b.success,
			RTTP50MS: pctOrNone(b.rtt, 50), RTTP99MS: pctOrNone(b.rtt, 99),
		})
	}
	return s
}

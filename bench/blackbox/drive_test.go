package main

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// fakeExporter answers /probe. Targets starting with "dead" fail after
// deadDelay; the others succeed after liveDelay.
func fakeExporter(liveDelay, deadDelay time.Duration, status int, hits *atomic.Int64) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		target := r.URL.Query().Get("target")
		ok, delay := 1, liveDelay
		if strings.HasPrefix(target, "dead") {
			ok, delay = 0, deadDelay
		}
		select {
		case <-time.After(delay):
		case <-r.Context().Done():
			return
		}
		if status != http.StatusOK {
			http.Error(w, "broken", status)
			return
		}
		fmt.Fprintf(w, "probe_success %d\nprobe_duration_seconds %g\nprobe_icmp_duration_seconds{phase=\"rtt\"} 0.002\n",
			ok, delay.Seconds())
	}))
}

func names(nLive, nDead int) []Target {
	var out []Target
	for i := range nLive {
		out = append(out, Target{Addr: fmt.Sprintf("live%d", i)})
	}
	for i := range nDead {
		out = append(out, Target{Addr: fmt.Sprintf("dead%d", i), Dead: true})
	}
	return out
}

func TestDrive(t *testing.T) {
	type expected struct {
		requests     int // exact
		liveSuccess  int
		deadRequests int
		errKind      string // key expected in HTTPErrors, "" for none
		minLiveP50MS float64
		err          bool
	}
	tests := []struct {
		description string
		liveDelay   time.Duration
		deadDelay   time.Duration
		status      int
		targets     []Target
		interval    time.Duration
		warmup      time.Duration
		measure     time.Duration
		timeout     time.Duration
		expected    expected
	}{
		{
			description: "positive: fast server, rate held, warm-up not counted",
			status:      http.StatusOK, targets: names(10, 0),
			interval: 100 * time.Millisecond, warmup: 100 * time.Millisecond, measure: 200 * time.Millisecond, timeout: time.Second,
			expected: expected{requests: 20, liveSuccess: 20},
		},
		{
			description: "positive: live and dead targets are counted apart",
			deadDelay:   30 * time.Millisecond, status: http.StatusOK, targets: names(8, 2),
			interval: 100 * time.Millisecond, measure: 200 * time.Millisecond, timeout: time.Second,
			expected: expected{requests: 20, liveSuccess: 16, deadRequests: 4},
		},
		{
			description: "positive: open loop, a slow server does not lower the request rate",
			liveDelay:   300 * time.Millisecond, status: http.StatusOK, targets: names(10, 0),
			interval: 100 * time.Millisecond, measure: 200 * time.Millisecond, timeout: 2 * time.Second,
			expected: expected{requests: 20, liveSuccess: 20, minLiveP50MS: 290},
		},
		{
			description: "negative: server slower than the timeout",
			liveDelay:   3 * time.Second, status: http.StatusOK, targets: names(5, 0),
			interval: 100 * time.Millisecond, measure: 100 * time.Millisecond, timeout: 50 * time.Millisecond,
			expected: expected{requests: 5, errKind: "timeout"},
		},
		{
			description: "negative: server answers 500",
			status:      http.StatusInternalServerError, targets: names(5, 0),
			interval: 100 * time.Millisecond, measure: 100 * time.Millisecond, timeout: time.Second,
			expected: expected{requests: 5, errKind: "status_500"},
		},
		{
			description: "boundary: one target, one interval",
			status:      http.StatusOK, targets: names(1, 0),
			interval: 50 * time.Millisecond, measure: 50 * time.Millisecond, timeout: time.Second,
			expected: expected{requests: 1, liveSuccess: 1},
		},
		{
			description: "negative: no targets",
			status:      http.StatusOK, interval: time.Second, measure: time.Second, timeout: time.Second,
			expected: expected{err: true},
		},
		{
			description: "negative: zero measured time",
			status:      http.StatusOK, targets: names(1, 0), interval: time.Second, timeout: time.Second,
			expected: expected{err: true},
		},
		{
			description: "corner: more targets than nanoseconds in the interval",
			status:      http.StatusOK, targets: names(11, 0), interval: 10 * time.Nanosecond, measure: time.Second, timeout: time.Second,
			expected: expected{err: true},
		},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			var hits atomic.Int64
			srv := fakeExporter(tt.liveDelay, tt.deadDelay, tt.status, &hits)
			defer srv.Close()
			var log bytes.Buffer
			sum, err := Drive(context.Background(), DriveConfig{
				BaseURL: srv.URL, Module: "icmp", Targets: tt.targets,
				Interval: tt.interval, Warmup: tt.warmup, Measure: tt.measure, Timeout: tt.timeout, Log: &log,
				// The client timeout is the scrape timeout plus a second; cut that for the test.
				Client: &http.Client{Timeout: tt.timeout},
			})
			if (err != nil) != tt.expected.err {
				t.Fatalf("error = %v, expected error %t", err, tt.expected.err)
			}
			if err != nil {
				return
			}
			e := tt.expected
			if sum.Requests != e.requests || sum.LiveSuccess != e.liveSuccess || sum.DeadRequests != e.deadRequests {
				t.Errorf("requests, live ok, dead = %d, %d, %d; expected %d, %d, %d",
					sum.Requests, sum.LiveSuccess, sum.DeadRequests, e.requests, e.liveSuccess, e.deadRequests)
			}
			if sum.DeadSuccess != 0 {
				t.Errorf("%d dead targets succeeded", sum.DeadSuccess)
			}
			if e.errKind != "" && sum.HTTPErrors[e.errKind] != e.requests {
				t.Errorf("errors = %v, expected %d of kind %s", sum.HTTPErrors, e.requests, e.errKind)
			}
			if e.errKind == "" && len(sum.HTTPErrors) != 0 {
				t.Errorf("unexpected errors %v", sum.HTTPErrors)
			}
			if sum.LiveP50MS < e.minLiveP50MS {
				t.Errorf("live p50 = %g ms, expected at least %g", sum.LiveP50MS, e.minLiveP50MS)
			}
			// A driver that waited for the server would start requests a whole
			// server delay (300 ms) late. The bound is loose so that a busy test
			// machine does not fail it.
			if sum.MaxLateMS > 100 {
				t.Errorf("%d requests started late (max %g ms)", sum.Late, sum.MaxLateMS)
			}
			if sum.EndUnix-sum.StartUnix < tt.measure.Seconds()*0.99 {
				t.Errorf("measured time %g s, expected %g", sum.EndUnix-sum.StartUnix, tt.measure.Seconds())
			}
			wantLines := int((tt.warmup+tt.measure)/(tt.interval/time.Duration(len(tt.targets)))) + 1 // header
			if got := strings.Count(log.String(), "\n"); got != wantLines {
				t.Errorf("log has %d lines, expected %d", got, wantLines)
			}
		})
	}
}

func TestDriveCancel(t *testing.T) {
	var hits atomic.Int64
	srv := fakeExporter(0, 0, http.StatusOK, &hits)
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	start := time.Now()
	sum, err := Drive(ctx, DriveConfig{
		BaseURL: srv.URL, Module: "icmp", Targets: names(10, 0),
		Interval: 100 * time.Millisecond, Measure: 10 * time.Second, Timeout: time.Second,
	})
	if err == nil {
		t.Error("expected the context error")
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("took %s to stop after cancel", d)
	}
	if sum.Requests == 0 || sum.Requests > 20 {
		t.Errorf("%d requests before cancel at 80 ms, expected a few", sum.Requests)
	}
}

func TestDriveSendsScrapeTimeout(t *testing.T) {
	var got atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.Store(r.Header.Get("X-Prometheus-Scrape-Timeout-Seconds") + " " + r.URL.RawQuery)
		fmt.Fprintln(w, "probe_success 1")
	}))
	defer srv.Close()
	_, err := Drive(context.Background(), DriveConfig{
		BaseURL: srv.URL, Module: "icmp_x", Targets: []Target{{Addr: "fd20:20::1"}},
		Interval: 20 * time.Millisecond, Measure: 20 * time.Millisecond, Timeout: 2500 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	const expected = "2.5 module=icmp_x&target=fd20%3A20%3A%3A1"
	if got.Load() != expected {
		t.Errorf("got %q, expected %q", got.Load(), expected)
	}
}

package main

import (
	"fmt"
	"io"
	"net/http"
	"runtime"
	"runtime/metrics"
	"time"
)

// The /metrics names. bbcmp collect keeps these (see exporterKeep in
// bench/blackbox/collect.go).
var runtimeSamples = []metrics.Sample{
	{Name: "/cpu/classes/gc/total:cpu-seconds"},
	{Name: "/gc/cycles/total:gc-cycles"},
	{Name: "/memory/classes/heap/objects:bytes"},
	{Name: "/gc/heap/allocs:bytes"},
	{Name: "/gc/heap/allocs:objects"},
	{Name: "/sched/latencies:seconds"},
}

// histP99 is the 99th percentile of a runtime histogram (upper bucket edge).
func histP99(h *metrics.Float64Histogram) float64 {
	var n uint64
	for _, c := range h.Counts {
		n += c
	}
	if n == 0 {
		return 0
	}
	want := (n*99 + 99) / 100
	var seen uint64
	for i, c := range h.Counts {
		seen += c
		if seen >= want {
			return h.Buckets[i+1]
		}
	}
	return h.Buckets[len(h.Buckets)-1]
}

// writeMetrics writes the process's runtime numbers and the engine counters
// in Prometheus text format.
func writeMetrics(w io.Writer, c engineCounters) {
	s := make([]metrics.Sample, len(runtimeSamples))
	copy(s, runtimeSamples)
	metrics.Read(s)
	f := func(i int) float64 {
		switch s[i].Value.Kind() {
		case metrics.KindFloat64:
			return s[i].Value.Float64()
		case metrics.KindUint64:
			return float64(s[i].Value.Uint64())
		case metrics.KindFloat64Histogram:
			return histP99(s[i].Value.Float64Histogram())
		default:
			return 0
		}
	}
	fmt.Fprintf(w, "go_goroutines %d\n", runtime.NumGoroutine())
	fmt.Fprintf(w, "ieload_gc_cpu_seconds_total %g\n", f(0))
	fmt.Fprintf(w, "ieload_gc_cycles_total %g\n", f(1))
	fmt.Fprintf(w, "ieload_heap_objects_bytes %g\n", f(2))
	fmt.Fprintf(w, "go_memstats_heap_inuse_bytes %g\n", f(2))
	fmt.Fprintf(w, "go_memstats_alloc_bytes_total %g\n", f(3))
	fmt.Fprintf(w, "go_memstats_mallocs_total %g\n", f(4))
	fmt.Fprintf(w, "ieload_sched_latency_p99_seconds %g\n", f(5))
	if c != nil {
		fmt.Fprintf(w, "ieload_rejected_replies_total %d\n", c.RejectedReplies())
		if _, ok := c.(lateCounter); ok {
			fmt.Fprintf(w, "ieload_late_replies_total %d\n", lateReplies(c))
		}
		if bounds, counts, ok := readDelays(c); ok {
			writeDelayHist(w, "ieload_read_delay_seconds", bounds, counts)
		}
		if bounds, counts, ok := writeDelays(c); ok {
			writeDelayHist(w, "ieload_write_delay_seconds", bounds, counts)
		}
	}
}

// writeDelayHist writes one of the engine's delay histograms as the
// Prometheus histogram name: cumulative buckets by upper bound, then +Inf,
// count and sum. The sum is not kept, so it is 0.
func writeDelayHist(w io.Writer, name string, bounds []time.Duration, counts []uint64) {
	if len(counts) != len(bounds)+1 {
		return
	}
	var cum uint64
	for i, b := range bounds {
		cum += counts[i]
		fmt.Fprintf(w, "%s_bucket{le=\"%g\"} %d\n", name, b.Seconds(), cum)
	}
	cum += counts[len(bounds)]
	fmt.Fprintf(w, "%s_bucket{le=\"+Inf\"} %d\n", name, cum)
	fmt.Fprintf(w, "%s_count %d\n", name, cum)
	fmt.Fprintf(w, "%s_sum 0\n", name)
}

// engineCounters are the engine's own counters that /metrics shows; late
// replies too if it has them (lateCounter).
type engineCounters interface {
	RejectedReplies() uint64
}

func metricsHandler(c engineCounters) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		writeMetrics(w, c)
	})
}

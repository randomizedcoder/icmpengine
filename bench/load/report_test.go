package main

import (
	"bytes"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestDelta(t *testing.T) {
	samples := []Sample{
		{"t": 10, "c": 100, "r": 5},
		{"t": 11, "c": 150, "r": 7},
		{"t": 12, "c": 250, "r": 2},
		{"t": 13, "c": 300},
	}
	tests := []struct {
		description string
		t0, t1      float64
		keys        []string
		expected    float64
		expectedOK  bool
	}{
		{description: "positive: window inside the samples", t0: 11, t1: 12, keys: []string{"c"}, expected: 100, expectedOK: true},
		{description: "positive: window between samples takes the outer ones", t0: 10.5, t1: 11.5, keys: []string{"c"}, expected: 150, expectedOK: true},
		{description: "boundary: window exactly the first and last sample", t0: 10, t1: 13, keys: []string{"c"}, expected: 200, expectedOK: true},
		{description: "negative: window starts before the first sample", t0: 9, t1: 12, keys: []string{"c"}},
		{description: "negative: window ends after the last sample", t0: 10, t1: 14, keys: []string{"c"}},
		{description: "negative: key missing at one end", t0: 10, t1: 13, keys: []string{"r"}},
		{description: "corner: counter went down (process restarted)", t0: 11, t1: 12, keys: []string{"r"}},
		{description: "corner: no samples", t0: 0, t1: 1, keys: []string{"c"}},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			in := samples
			if strings.HasPrefix(tt.description, "corner: no samples") {
				in = nil
			}
			got, ok := delta(in, tt.t0, tt.t1, tt.keys...)
			if ok != tt.expectedOK || got != tt.expected {
				t.Errorf("got %g, %t; expected %g, %t", got, ok, tt.expected, tt.expectedOK)
			}
		})
	}
}

func TestRate(t *testing.T) {
	samples := []Sample{{"t": 9, "c": 0}, {"t": 12, "c": 60}}
	tests := []struct {
		description string
		t0, t1      float64
		expected    float64
		expectedOK  bool
	}{
		{description: "positive: divided by the samples' span, not the window", t0: 10, t1: 11, expected: 20, expectedOK: true},
		{description: "boundary: window equal to the span", t0: 9, t1: 12, expected: 20, expectedOK: true},
		{description: "negative: window not covered", t0: 8, t1: 11},
		{description: "corner: both ends on one sample", t0: 9, t1: 9},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			got, ok := rate(samples, tt.t0, tt.t1, "c")
			if ok != tt.expectedOK || math.Abs(got-tt.expected) > 1e-9 {
				t.Errorf("got %g, %t; expected %g, %t", got, ok, tt.expected, tt.expectedOK)
			}
		})
	}
}

func TestSoftirqMaxPct(t *testing.T) {
	tests := []struct {
		description string
		samples     []Sample
		expected    float64
	}{
		{
			description: "positive: busiest CPU over the window",
			samples: []Sample{
				{"t": 0, "cpu.softirq_s": 0, "cpu0.softirq_s": 0, "cpu1.softirq_s": 0},
				{"t": 10, "cpu.softirq_s": 9, "cpu0.softirq_s": 1, "cpu1.softirq_s": 8},
			},
			expected: 80,
		},
		{description: "boundary: one sample, no window", samples: []Sample{{"t": 0, "cpu0.softirq_s": 1}}, expected: 0},
		{description: "negative: no per-CPU counters", samples: []Sample{{"t": 0}, {"t": 10}}, expected: 0},
		{
			description: "corner: the all-CPU total is not taken for one CPU",
			samples:     []Sample{{"t": 0, "cpu.softirq_s": 0, "cpu0.softirq_s": 0}, {"t": 10, "cpu.softirq_s": 30, "cpu0.softirq_s": 1}},
			expected:    10,
		},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			if got := softirqMaxPct(tt.samples, 0, 10); math.Abs(got-tt.expected) > 1e-9 {
				t.Errorf("got %g, expected %g", got, tt.expected)
			}
		})
	}
}

// writeRun writes a run directory as run.sh leaves it.
func writeRun(t *testing.T, dir string, responder []Sample, engine []Sample, sum Summary) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(name string, samples []Sample) {
		var b bytes.Buffer
		for _, s := range samples {
			_ = json.NewEncoder(&b).Encode(s)
		}
		if err := os.WriteFile(filepath.Join(dir, name), b.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("collect-engine.jsonl", engine)
	write("collect-hp2.jsonl", responder)
	js, _ := json.Marshal(sum)
	files := map[string]string{
		"params.env":   "ROW=\"A1-1k\"\nRUN=1\nRESPONDERS=\"hp2\"\nTARGETS=1000\nPROFILED=0\nICMPENGINE_COMMIT=abc123\n",
		"summary.json": string(js),
		"done":         "",
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestLoadRun(t *testing.T) {
	sum := Summary{WarmEndUnix: 100, MeasEndUnix: 160, SentPerS: 1000, Live: Counts{Pings: 600, Packets: 60000, OK: 60000}, LiveSuccessPct: 100}
	engine := []Sample{
		{"t": 99, "proc.utime_s": 10, "proc.stime_s": 5, "icmp.sock_drops": 0, "Icmp.OutEchos": 0, "exp.ieload_gc_cpu_seconds_total": 1, "exp.go_goroutines": 1000},
		{"t": 130, "exp.go_goroutines": 1500, "exp.ieload_heap_objects_bytes": 64 << 20},
		{"t": 161, "proc.utime_s": 40, "proc.stime_s": 20, "icmp.sock_drops": 7, "Icmp.OutEchos": 62000, "exp.ieload_gc_cpu_seconds_total": 4.5, "exp.go_goroutines": 1200},
	}
	resp := func(in, out, drop float64) []Sample {
		return []Sample{
			{"t": 90, "Icmp.InEchos": 0, "Icmp.OutEchoReps": 0, "nic.enp1s0f0np0.rx_out_of_buffer": 0, "cpu2.softirq_s": 0},
			{"t": 170, "Icmp.InEchos": in, "Icmp.OutEchoReps": out, "nic.enp1s0f0np0.rx_out_of_buffer": drop, "cpu2.softirq_s": 20},
		}
	}
	tests := []struct {
		description   string
		responder     []Sample
		engine        []Sample
		expectedValid bool
		expectedWhy   string
		noPings       bool          // the summary counts no whole Ping
		readDelay     *DelaySummary // the summary's read delays
		writeDelay    *DelaySummary // the summary's write delays
		sockets       *SocketUse    // the summary's sockets
		expectedCSV   string        // in the run's CSV line
		check         func(t *testing.T, r RunResult)
	}{
		{
			description: "positive: CPU per packet, GC share, drops and maxima from the measured window",
			responder:   resp(60000, 60000, 0), engine: engine, expectedValid: true,
			check: func(t *testing.T, r RunResult) {
				want := map[string]float64{
					"cpu_us_per_packet": 45.0 / 62 / 1000 * 1e6, "cpu_cores": 45.0 / 62, "gc_cpu_pct": 100 * 3.5 / 45,
					"kernel_out_per_s": 62000.0 / 62,
					"sock_drops":       7, "goroutines_max": 1500, "heap_mb_max": 64, "resp_softirq_max_pct": 25,
				}
				for k, v := range want {
					if math.Abs(r.Values[k]-v) > 1e-6 {
						t.Errorf("%s = %g, expected %g", k, r.Values[k], v)
					}
				}
			},
		},
		{description: "negative: responder dropped requests", responder: resp(60000, 59000, 0), engine: engine, expectedWhy: "answered 1000 fewer"},
		{
			description: "positive: failed sends of both families explain unanswered requests",
			responder: []Sample{
				{"t": 90, "Icmp.InEchos": 0, "Icmp.OutEchoReps": 0, "Icmp.OutErrors": 100, "Icmp6InEchos": 0, "Icmp6OutEchoReplies": 0, "Icmp6OutErrors": 50},
				{"t": 170, "Icmp.InEchos": 6e5, "Icmp.OutEchoReps": 599998, "Icmp.OutErrors": 102, "Icmp6InEchos": 6e5, "Icmp6OutEchoReplies": 599997, "Icmp6OutErrors": 53},
			},
			engine: engine, expectedValid: true,
			check: func(t *testing.T, r RunResult) {
				if got := r.Values["resp_unanswered"]; got != 5 {
					t.Errorf("resp_unanswered = %g, expected 5", got)
				}
			},
		},
		{description: "negative: responder NIC dropped", responder: resp(60000, 60000, 12), engine: engine, expectedWhy: "responder NIC hp2 dropped 12"},
		{description: "negative: engine host not sampled over the window", responder: resp(1, 1, 0), engine: engine[1:2], expectedWhy: "not sampled: engine host"},
		{description: "corner: responder collect file missing", responder: nil, engine: engine, expectedWhy: "not sampled: hp2"},
		{description: "negative: no Ping finished", responder: resp(60000, 60000, 0), engine: engine, noPings: true, expectedWhy: "no Ping finished"},
		{
			description: "positive: read delay columns", responder: resp(60000, 60000, 0), engine: engine, expectedValid: true,
			readDelay: &DelaySummary{N: 10, P50US: 4, P99US: 512}, expectedCSV: ",4.00,512.00,,,",
		},
		{
			description: "positive: write delay columns follow the read delay ones", responder: resp(60000, 60000, 0), engine: engine, expectedValid: true,
			readDelay: &DelaySummary{N: 10, P50US: 4, P99US: 512}, writeDelay: &DelaySummary{N: 10, P50US: 8, P99US: 4096},
			expectedCSV: ",4.00,512.00,8.00,4096.00,",
		},
		{
			description: "negative: no read delays leave the columns empty", responder: resp(60000, 60000, 0), engine: engine, expectedValid: true,
			expectedCSV: ",0,,,,,", // late, then the empty read- and write-delay columns
		},
		{
			description: "positive: sockets columns follow the write delay ones", responder: resp(60000, 60000, 0), engine: engine, expectedValid: true,
			writeDelay:  &DelaySummary{N: 10, P50US: 8, P99US: 4096},
			sockets:     &SocketUse{Min: 1, Max: 4, End: 2, Changes: make([]SocketChange, 3)},
			expectedCSV: ",8.00,4096.00,1,4,2,3,",
		},
		{
			description: "negative: an engine that does not tell its sockets leaves them empty", responder: resp(60000, 60000, 0), engine: engine, expectedValid: true,
			writeDelay:  &DelaySummary{N: 10, P50US: 8, P99US: 4096},
			expectedCSV: ",8.00,4096.00,,,,,",
		},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			root := t.TempDir()
			s := sum
			if tt.noPings {
				s.Live.Pings = 0
			}
			s.ReadDelay, s.WriteDelay, s.Sockets = tt.readDelay, tt.writeDelay, tt.sockets
			writeRun(t, filepath.Join(root, "A1-1k", "1"), tt.responder, tt.engine, s)
			runs, err := loadRuns(root)
			if err != nil {
				t.Fatal(err)
			}
			if len(runs) != 1 {
				t.Fatalf("%d runs, expected 1", len(runs))
			}
			r := runs[0]
			if r.Valid != tt.expectedValid || !strings.Contains(r.Reason, tt.expectedWhy) {
				t.Fatalf("valid %t (%q), expected %t with %q", r.Valid, r.Reason, tt.expectedValid, tt.expectedWhy)
			}
			if tt.check != nil {
				tt.check(t, r)
			}
			var csv, md bytes.Buffer
			WriteCSV(&csv, runs)
			WriteSummary(&md, runs)
			if !strings.Contains(csv.String(), tt.expectedCSV) {
				t.Errorf("CSV lacks %q:\n%s", tt.expectedCSV, csv.String())
			}
			if lines := strings.Count(csv.String(), "\n"); lines != 2 {
				t.Errorf("CSV has %d lines, expected a header and one run", lines)
			}
			if h, l, _ := strings.Cut(csv.String(), "\n"); r.Reason == "" && strings.Count(h, ",") != strings.Count(l, ",") {
				t.Errorf("the CSV line has not as many columns as its header:\n%s", csv.String())
			}
			if rows := strings.Split(strings.TrimSpace(md.String()), "\n"); len(rows) != 3 || strings.Count(rows[0], "|") != strings.Count(rows[1], "|") || strings.Count(rows[0], "|") != strings.Count(rows[2], "|") {
				t.Errorf("the summary's rows differ in columns:\n%s", md.String())
			}
			if !strings.Contains(md.String(), "| A1-1k | 1 (") {
				t.Errorf("summary lacks the row:\n%s", md.String())
			}
		})
	}
}

func TestQueueCheck(t *testing.T) {
	q := func(s Sample, handle string, qlen, limit, drops float64) Sample {
		k := "qdisc.eth0." + handle + "."
		s[k+"qlen"], s[k+"limit"], s[k+"drops"] = qlen, limit, drops
		return s
	}
	mix := Sample{}
	for i := range 8 {
		q(mix, string(rune('2'+i))+"0", 10000, 100000, 1)
	}
	q(mix, "50", 95000, 100000, 1)
	tests := []struct {
		description string
		samples     []Sample
		expected    QueueCheck
	}{
		{description: "positive: the peak is in the middle, the drops at the end",
			samples:  []Sample{q(Sample{}, "8001", 5, 100, 0), q(Sample{}, "8001", 50, 100, 1), q(Sample{}, "8001", 7, 100, 3)},
			expected: QueueCheck{Sampled: true, Peak: 50, Limit: 100, Drops: 3}},
		{description: "corner: 8 queues of a mix, one at 95,000: the largest, not the sum", samples: []Sample{mix},
			expected: QueueCheck{Sampled: true, Peak: 95000, Limit: 100000, Drops: 8}},
		{description: "corner: the fullest is not the longest", samples: []Sample{q(q(Sample{}, "20", 500, 100000, 0), "30", 95, 100, 0)},
			expected: QueueCheck{Sampled: true, Peak: 95, Limit: 100}},
		{description: "boundary: an empty queue is still measured", samples: []Sample{q(Sample{}, "8001", 0, 100, 0)},
			expected: QueueCheck{Sampled: true, Limit: 100}},
		{description: "negative: no netem", samples: []Sample{{"t": 1, "nic.eth0.rx_packets": 5}}},
		{description: "negative: no samples"},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			if got := queueCheck(tt.samples); got != tt.expected {
				t.Errorf("got %+v, expected %+v", got, tt.expected)
			}
		})
	}
}

func TestClockCheck(t *testing.T) {
	s := func(t, ppm float64) Sample { return Sample{"t": t, "clock.rate_ppm": ppm} }
	tests := []struct {
		description string
		samples     []Sample
		expected    ClockCheck
	}{
		{description: "positive: the furthest keeps its sign", samples: []Sample{s(10, 5), s(11, -900), s(12, 300)}, expected: ClockCheck{Sampled: true, PPM: -900}},
		{description: "boundary: both ends of the window count", samples: []Sample{s(10, 7), s(20, 8)}, expected: ClockCheck{Sampled: true, PPM: 8}},
		{description: "boundary: a rate of 0 is still sampled", samples: []Sample{s(15, 0)}, expected: ClockCheck{Sampled: true}},
		{description: "negative: only outside the window", samples: []Sample{s(9.9, 900), s(20.1, 900)}},
		{description: "negative: samples without the key", samples: []Sample{{"t": 15}}},
		{description: "corner: no samples"},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			if got := clockCheck(tt.samples, 10, 20); got != tt.expected {
				t.Errorf("got %+v, expected %+v", got, tt.expected)
			}
		})
	}
}

func TestNetemOf(t *testing.T) {
	tests := []struct {
		description                 string
		params                      map[string]string
		expectedNetem, expectedLoss bool
	}{
		{description: "positive: delay", params: map[string]string{"DELAY_MS": "200", "LOSS_PCT": "0"}, expectedNetem: true},
		{description: "positive: loss", params: map[string]string{"DELAY_MS": "0", "LOSS_PCT": "2"}, expectedNetem: true, expectedLoss: true},
		{description: "positive: a mix with loss", params: map[string]string{"MIX": "internet"}, expectedNetem: true, expectedLoss: true},
		{description: "positive: a mix without", params: map[string]string{"MIX": "late"}, expectedNetem: true},
		{description: "negative: a row without netem", params: map[string]string{"DELAY_MS": "0", "LOSS_PCT": "0", "NETEM": "", "MIX": ""}},
		{description: "boundary: nothing known"},
		{description: "corner: loss among the other options", params: map[string]string{"NETEM": "loss gemodel 1%"}, expectedNetem: true, expectedLoss: true},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			if n, l := netemOf(tt.params); n != tt.expectedNetem || l != tt.expectedLoss {
				t.Errorf("netem %t, loss %t; expected %t, %t", n, l, tt.expectedNetem, tt.expectedLoss)
			}
		})
	}
}

// The queue samples of a whole run directory, from the responder's file to
// the validity and the CSV.
func TestLoadRunQueues(t *testing.T) {
	const sampled = "DELAY_MS=200\nQDISC_SAMPLED=1\n"
	tests := []struct {
		description   string
		params        string
		qlen, drops   float64
		noQueue       bool
		clock         []float64 // clock rates of the engine host and the responder, if sampled
		expectedValid bool
		expectedWhy   string
		expectedCSV   string
	}{
		{description: "positive: 20,000 queued, none dropped", params: sampled, qlen: 20000, expectedValid: true, expectedCSV: ",20000.00,0.00,"},
		{description: "negative: 3 dropped at the tail", params: sampled, qlen: 20000, drops: 3, expectedWhy: "tail drop on hp2: 3", expectedCSV: ",20000.00,3.00,"},
		{description: "negative: the queue was to be sampled and was not", params: sampled, noQueue: true, expectedWhy: "not measured: hp2"},
		{description: "corner: results from before the queues were sampled", params: "DELAY_MS=200\n", noQueue: true, expectedValid: true},
		{description: "corner: an override took the netem away", params: sampled + "DELAY_MS=0\n", noQueue: true, expectedValid: true},
		{description: "positive: clocks steady", params: sampled + "CLOCK_SAMPLED=1\n", clock: []float64{1, -6}, expectedValid: true, expectedCSV: ",6.00,"},
		{description: "negative: the responder's clock 5 % slow", params: sampled + "CLOCK_SAMPLED=1\n", clock: []float64{1, -50000}, expectedWhy: "clock of hp2 ran -50000 ppm", expectedCSV: ",50000.00,"},
		{description: "negative: the clocks were to be sampled and were not", params: sampled + "CLOCK_SAMPLED=1\n", expectedWhy: "clock not measured: engine host; clock not measured: hp2"},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			root := t.TempDir()
			dir := filepath.Join(root, "H1-200", "1")
			resp := []Sample{{"t": 90}, {"t": 130}, {"t": 170}}
			if !tt.noQueue {
				for _, s := range resp {
					s["qdisc.eth0.8001.qlen"], s["qdisc.eth0.8001.limit"], s["qdisc.eth0.8001.drops"] = tt.qlen, 100000, tt.drops
				}
			}
			engine := []Sample{{"t": 99, "proc.utime_s": 1, "proc.stime_s": 1}, {"t": 161, "proc.utime_s": 2, "proc.stime_s": 2}}
			if tt.clock != nil {
				engine = slices.Insert(engine, 1, Sample{"t": 130, "clock.rate_ppm": tt.clock[0]})
				resp[1]["clock.rate_ppm"] = tt.clock[1]
			}
			writeRun(t, dir, resp, engine, Summary{WarmEndUnix: 100, MeasEndUnix: 160, SentPerS: 1, Live: Counts{Pings: 1}})
			f, err := os.OpenFile(filepath.Join(dir, "params.env"), os.O_APPEND|os.O_WRONLY, 0)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := f.WriteString(tt.params); err != nil {
				t.Fatal(err)
			}
			_ = f.Close()
			runs, err := loadRuns(root)
			if err != nil || len(runs) != 1 {
				t.Fatalf("%d runs, %v", len(runs), err)
			}
			if r := runs[0]; r.Valid != tt.expectedValid || !strings.Contains(r.Reason, tt.expectedWhy) {
				t.Errorf("valid %t (%q), expected %t with %q", r.Valid, r.Reason, tt.expectedValid, tt.expectedWhy)
			}
			var csv bytes.Buffer
			WriteCSV(&csv, runs)
			if !strings.Contains(csv.String(), tt.expectedCSV) {
				t.Errorf("CSV lacks %q:\n%s", tt.expectedCSV, csv.String())
			}
		})
	}
}

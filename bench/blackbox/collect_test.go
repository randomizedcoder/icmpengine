package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestParseProcStat(t *testing.T) {
	const good = "4242 (blackbox exp) r) S 1 4242 4242 0 -1 4194560 302 0 0 0 1234 567 0 0 20 0 17 0 844402 17494016 2560 18446744073709551615 1 1"
	tests := []struct {
		description string
		line        string
		expected    Sample // nil for an error
	}{
		{
			description: "positive: command name with a space and a bracket",
			line:        good,
			expected:    Sample{"proc.utime_s": 12.34, "proc.stime_s": 5.67, "proc.threads": 17, "proc.rss_bytes": 2560 * 4096},
		},
		{
			description: "boundary: exactly the fields needed",
			line:        "1 (x) S 1 1 1 0 -1 0 0 0 0 0 100 200 0 0 20 0 1 0 5 6 7",
			expected:    Sample{"proc.utime_s": 1, "proc.stime_s": 2, "proc.threads": 1, "proc.rss_bytes": 7 * 4096},
		},
		{description: "negative: one field short", line: "1 (x) S 1 1 1 0 -1 0 0 0 0 0 100 200 0 0 20 0 1 0 5 6"},
		{description: "negative: no command name", line: "1 x S 1 1"},
		{description: "negative: empty", line: ""},
		{description: "corner: a number that does not parse", line: "1 (x) S 1 1 1 0 -1 0 0 0 0 0 abc 200 0 0 20 0 1 0 5 6 7"},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			got := Sample{}
			err := parseProcStat(tt.line, got)
			if (err == nil) != (tt.expected != nil) {
				t.Fatalf("error = %v, expected values %v", err, tt.expected)
			}
			for k, v := range tt.expected {
				if got[k] != v {
					t.Errorf("%s = %g, expected %g", k, got[k], v)
				}
			}
		})
	}
}

func TestParseSNMP(t *testing.T) {
	tests := []struct {
		description string
		input       string
		expected    Sample // nil for an error
	}{
		{
			description: "positive: kept and skipped protocols",
			input:       "Icmp: InMsgs InEchos\nIcmp: 15 5\nTcp: ActiveOpens\nTcp: 9\n",
			expected:    Sample{"Icmp.InMsgs": 15, "Icmp.InEchos": 5},
		},
		{description: "boundary: empty file", input: "", expected: Sample{}},
		{description: "negative: names line without a values line", input: "Icmp: InMsgs\n"},
		{description: "negative: more names than values", input: "Icmp: InMsgs InEchos\nIcmp: 15\n"},
		{description: "negative: protocols do not match", input: "Icmp: InMsgs\nIp: 15\n"},
		{description: "negative: value does not parse", input: "Icmp: InMsgs\nIcmp: x\n"},
		{description: "corner: a skipped protocol may hold a negative value", input: "Tcp: MaxConn\nTcp: -1\n", expected: Sample{}},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			got := Sample{}
			err := parseSNMP(strings.NewReader(tt.input), snmpKeep, got)
			if (err == nil) != (tt.expected != nil) {
				t.Fatalf("error = %v, expected values %v", err, tt.expected)
			}
			if err == nil && len(got) != len(tt.expected) {
				t.Fatalf("got %v, expected %v", got, tt.expected)
			}
			for k, v := range tt.expected {
				if got[k] != v {
					t.Errorf("%s = %g, expected %g", k, got[k], v)
				}
			}
		})
	}
}

func TestParseSNMP6AndSoftnet(t *testing.T) {
	tests := []struct {
		description string
		parse       func(Sample) error
		expected    Sample // nil for an error
	}{
		{
			description: "positive: snmp6 keeps the listed prefixes only",
			parse: func(s Sample) error {
				return parseSNMP6(strings.NewReader("Icmp6InEchos \t3\nIp6OutRequests 9\nIp6InDiscards 1\n"), snmp6Keep, s)
			},
			expected: Sample{"Icmp6InEchos": 3, "Ip6InDiscards": 1},
		},
		{
			description: "negative: snmp6 value does not parse",
			parse:       func(s Sample) error { return parseSNMP6(strings.NewReader("Icmp6InEchos x\n"), snmp6Keep, s) },
		},
		{
			description: "corner: snmp6 line with three fields is skipped",
			parse:       func(s Sample) error { return parseSNMP6(strings.NewReader("Icmp6InEchos 3 4\n"), snmp6Keep, s) },
			expected:    Sample{},
		},
		{
			description: "positive: softnet sums over CPUs, in hex",
			parse: func(s Sample) error {
				return parseSoftnet(strings.NewReader("0000000a 00000001 00000002 0\n00000010 00000000 00000003 0\n"), s)
			},
			expected: Sample{"softnet.processed": 26, "softnet.dropped": 1, "softnet.time_squeeze": 5},
		},
		{
			description: "boundary: softnet with no CPUs",
			parse:       func(s Sample) error { return parseSoftnet(strings.NewReader(""), s) },
			expected:    Sample{"softnet.processed": 0, "softnet.dropped": 0, "softnet.time_squeeze": 0},
		},
		{
			description: "negative: softnet line cut short",
			parse:       func(s Sample) error { return parseSoftnet(strings.NewReader("0000000a 00000001\n"), s) },
		},
		{
			description: "negative: softnet field is not hex",
			parse:       func(s Sample) error { return parseSoftnet(strings.NewReader("zz 0 0\n"), s) },
		},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			got := Sample{}
			err := tt.parse(got)
			if (err == nil) != (tt.expected != nil) {
				t.Fatalf("error = %v, expected values %v", err, tt.expected)
			}
			if err == nil && len(got) != len(tt.expected) {
				t.Fatalf("got %v, expected %v", got, tt.expected)
			}
			for k, v := range tt.expected {
				if got[k] != v {
					t.Errorf("%s = %g, expected %g", k, got[k], v)
				}
			}
		})
	}
}

// The files under testdata/proc/net were copied from hp1.
func TestCollectorSample(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("go_goroutines 42\nprocess_open_fds 9\nother_metric 1\n"))
	}))
	defer srv.Close()

	tests := []struct {
		description string
		collector   Collector
		expected    Sample
		absent      []string
		expectedErr bool
	}{
		{
			description: "positive: kernel counters, process and exporter metrics",
			collector:   Collector{Root: "testdata/proc", Pid: 4242, MetricsURL: srv.URL},
			expected: Sample{
				"Icmp.InEchos": 5, "Icmp.OutEchoReps": 5, "Icmp6InEchos": 3, "Icmp6OutEchoReplies": 3,
				"softnet.dropped": 0, "mem.available_bytes": 28200644 * 1024, "proc.utime_s": 12.34, "proc.fds": 3, "exp.go_goroutines": 42, "exp.process_open_fds": 9,
			},
			absent: []string{"exp.other_metric", "Tcp.ActiveOpens"},
		},
		{
			description: "positive: kernel counters only, as on the responder",
			collector:   Collector{Root: "testdata/proc"},
			expected:    Sample{"Icmp.InEchos": 5},
			absent:      []string{"proc.utime_s", "exp.go_goroutines"},
		},
		{
			description: "negative: process is gone; the rest is still sampled",
			collector:   Collector{Root: "testdata/proc", Pid: 1},
			expected:    Sample{"Icmp.InEchos": 5},
			absent:      []string{"proc.utime_s", "proc.fds"},
			expectedErr: true,
		},
		{
			description: "negative: exporter does not answer",
			collector:   Collector{Root: "testdata/proc", MetricsURL: "http://127.0.0.1:1/metrics"},
			expected:    Sample{"Icmp.InEchos": 5},
			absent:      []string{"exp.go_goroutines"},
			expectedErr: true,
		},
		{
			description: "corner: no /proc at all still gives a timestamp",
			collector:   Collector{Root: "testdata/none"},
			expected:    Sample{},
			absent:      []string{"Icmp.InEchos"},
			expectedErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			got, err := tt.collector.Sample(context.Background())
			if (err != nil) != tt.expectedErr {
				t.Fatalf("error = %v, expected error %t", err, tt.expectedErr)
			}
			if got["t"] <= 0 {
				t.Error("sample has no timestamp")
			}
			for k, v := range tt.expected {
				if got[k] != v {
					t.Errorf("%s = %g, expected %g", k, got[k], v)
				}
			}
			for _, k := range tt.absent {
				if _, ok := got[k]; ok {
					t.Errorf("%s is present, expected it to be absent", k)
				}
			}
		})
	}
}

func TestCollectorRun(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()
	var out, errs bytes.Buffer
	c := &Collector{Root: "testdata/proc"}
	if err := c.Run(ctx, 10*time.Millisecond, &out, &errs); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) < 3 {
		t.Fatalf("got %d samples in 60 ms at 10 ms, expected at least 3", len(lines))
	}
	for _, l := range lines {
		var s Sample
		if err := json.Unmarshal([]byte(l), &s); err != nil {
			t.Fatalf("line %q: %v", l, err)
		}
	}
	if errs.Len() != 0 {
		t.Errorf("unexpected errors: %s", errs.String())
	}
}

func TestParseMeminfo(t *testing.T) {
	tests := []struct {
		description string
		input       string
		expected    float64 // bytes; -1 for an error
	}{
		{description: "positive: a normal file", input: "MemTotal:       31735604 kB\nMemFree:        27500000 kB\nMemAvailable:   27742000 kB\n", expected: 27742000 * 1024},
		{description: "boundary: zero available", input: "MemAvailable: 0 kB\n", expected: 0},
		{description: "negative: no MemAvailable line", input: "MemTotal: 1 kB\n", expected: -1},
		{description: "negative: empty file", input: "", expected: -1},
		{description: "negative: value is not a number", input: "MemAvailable: lots kB\n", expected: -1},
		{description: "corner: a longer name with the same start is not taken", input: "MemAvailableX: 5 kB\nMemAvailable: 7 kB\n", expected: 7 * 1024},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			s := Sample{}
			err := parseMeminfo(strings.NewReader(tt.input), s)
			if tt.expected < 0 {
				if err == nil {
					t.Fatalf("no error, got %v", s)
				}
				return
			}
			if err != nil || s[keyMemAvailable] != tt.expected {
				t.Errorf("got %v, %v; expected %g", s[keyMemAvailable], err, tt.expected)
			}
		})
	}
}

func TestGuard(t *testing.T) {
	tests := []struct {
		description string
		samples     []Sample
		expected    []float64 // values Trip was called with
	}{
		{description: "positive: trips below the limit", samples: []Sample{{keyMemAvailable: 99}}, expected: []float64{99}},
		{description: "negative: plenty of memory", samples: []Sample{{keyMemAvailable: 500}}},
		{description: "boundary: exactly the limit does not trip", samples: []Sample{{keyMemAvailable: 100}}},
		{description: "negative: a sample without the value does not trip", samples: []Sample{{"t": 1}}},
		{description: "corner: trips once only", samples: []Sample{{keyMemAvailable: 50}, {keyMemAvailable: 40}}, expected: []float64{50}},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			var got []float64
			g := &Guard{MinAvailBytes: 100, Trip: func(v float64) { got = append(got, v) }}
			for _, s := range tt.samples {
				g.check(s)
			}
			if len(got) != len(tt.expected) || (len(got) > 0 && got[0] != tt.expected[0]) {
				t.Errorf("got %v, expected %v", got, tt.expected)
			}
		})
	}
	t.Run("corner: a nil guard is a no-op", func(t *testing.T) {
		var g *Guard
		g.check(Sample{keyMemAvailable: 0})
	})
}

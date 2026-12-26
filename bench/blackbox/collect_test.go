package main

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"runtime"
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
				"icmp.sock_drops": 7, "icmp.rxq_max_bytes": 0xa00, "icmp6.sock_drops": 0, "cpu.softirq_s": 0.3, "cpu1.softirq_s": 0.2,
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
			description: "negative: without the list of ping sockets; the rest is still sampled",
			collector:   Collector{Root: "testdata/proc", Pid: 4242, NoPingSockets: true},
			expected:    Sample{"Icmp.InEchos": 5, "proc.fds": 3, "cpu.softirq_s": 0.3},
			absent:      []string{"icmp.sock_drops", "icmp.rxq_max_bytes", "icmp6.sock_drops", "icmp6.rxq_max_bytes"},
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

func TestRatePPM(t *testing.T) {
	tests := []struct {
		description string
		tick, freq  int64
		expected    float64
	}{
		{description: "positive: fast by the frequency alone", tick: 10000, freq: 100 << 16, expected: 100},
		{description: "positive: tick and frequency together, as phc2sys sets a large offset", tick: 10720, freq: -(50 << 16), expected: 71950},
		{description: "negative: slow", tick: 9930, freq: 0, expected: -7000},
		{description: "boundary: the normal rate", tick: 10000, freq: 0, expected: 0},
		{description: "corner: a fraction of a ppm", tick: 10000, freq: -(1 << 15), expected: -0.5},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			if got := ratePPM(tt.tick, tt.freq); got != tt.expected {
				t.Errorf("got %g ppm, expected %g", got, tt.expected)
			}
		})
	}
}

// The collector must store the clock's rate, or every run is invalid.
func TestCollectorSamplesClock(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("adjtimex is Linux only")
	}
	s, err := (&Collector{Root: "testdata/proc"}).Sample(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := s[keyClockRate]; !ok {
		t.Errorf("no %s in the sample", keyClockRate)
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

func TestParseICMPSockets(t *testing.T) {
	const header = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n"
	line := func(rxq, drops string) string {
		return "  1: 00000000:0234 00000000:0000 07 00000000:" + rxq + " 00:00000000 00000000     0        0 81234 2 0000000000000000 " + drops + "\n"
	}
	tests := []struct {
		description string
		input       string
		expected    Sample // nil for an error
	}{
		{
			description: "positive: drops summed, largest receive queue kept",
			input:       header + line("00000100", "3") + line("00000a00", "4"),
			expected:    Sample{"icmp.sock_drops": 7, "icmp.rxq_max_bytes": 0xa00},
		},
		{description: "boundary: header only, no sockets", input: header, expected: Sample{"icmp.sock_drops": 0, "icmp.rxq_max_bytes": 0}},
		{description: "negative: empty file, no header", input: ""},
		{description: "negative: drops do not parse", input: header + line("00000000", "x")},
		{description: "negative: queue field without a colon", input: header + "  1: a b 07 00000000 00:0 0 0 0 1 2 p 0\n"},
		{description: "negative: too few fields", input: header + "  1: a b 07\n"},
		{description: "corner: blank line between sockets is skipped", input: header + line("00000001", "1") + "\n" + line("00000002", "2"), expected: Sample{"icmp.sock_drops": 3, "icmp.rxq_max_bytes": 2}},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			got := Sample{}
			err := parseICMPSockets(strings.NewReader(tt.input), "icmp", got)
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

func TestParseCPUSoftirq(t *testing.T) {
	tests := []struct {
		description string
		input       string
		expected    Sample // nil for an error
	}{
		{
			description: "positive: total and per CPU, in seconds",
			input:       "cpu  100 0 50 1000 0 0 300 0 0 0\ncpu0 50 0 25 500 0 0 100 0 0 0\ncpu1 50 0 25 500 0 0 200 0 0 0\nintr 1\n",
			expected:    Sample{"cpu.softirq_s": 3, "cpu0.softirq_s": 1, "cpu1.softirq_s": 2},
		},
		{description: "boundary: exactly eight fields", input: "cpu 1 2 3 4 5 6 7\n", expected: Sample{"cpu.softirq_s": 0.07}},
		{description: "negative: no cpu lines", input: "intr 1\nctxt 2\n"},
		{description: "negative: softirq does not parse", input: "cpu 1 2 3 4 5 6 x 8\n"},
		{description: "corner: a short cpu line is skipped", input: "cpu 1 2\ncpu0 0 0 0 0 0 0 50 0\n", expected: Sample{"cpu0.softirq_s": 0.5}},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			got := Sample{}
			err := parseCPUSoftirq(strings.NewReader(tt.input), got)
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

func TestParseEthtool(t *testing.T) {
	tests := []struct {
		description string
		input       string
		expected    Sample // nil for an error
		absent      []string
	}{
		{
			description: "positive: kept counters only, under the interface name",
			input:       "NIC statistics:\n     rx_packets: 10\n     rx_out_of_buffer: 2\n     rx_bytes: 999\n",
			expected:    Sample{"nic.eth0.rx_packets": 10, "nic.eth0.rx_out_of_buffer": 2},
			absent:      []string{"nic.eth0.rx_bytes"},
		},
		{description: "boundary: one kept counter", input: "     tx_packets_phy: 0\n", expected: Sample{"nic.eth0.tx_packets_phy": 0}},
		{description: "negative: none of the counters (wrong driver)", input: "NIC statistics:\n     rx_bytes: 1\n"},
		{description: "negative: empty output", input: ""},
		{description: "negative: kept counter does not parse", input: "     rx_packets: lots\n"},
		{description: "corner: per-queue counters with similar names are not kept", input: "     rx0_packets: 5\n     rx_packets: 6\n", expected: Sample{"nic.eth0.rx_packets": 6}, absent: []string{"nic.eth0.rx0_packets"}},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			got := Sample{}
			err := parseEthtool(strings.NewReader(tt.input), "eth0", nicKeep, got)
			if (err == nil) != (tt.expected != nil) {
				t.Fatalf("error = %v, expected values %v", err, tt.expected)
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

func TestParseQdiscs(t *testing.T) {
	// From iproute2 7.1.0.
	const netem = `{"kind":"netem","handle":"8001:","root":true,"refcnt":2,"options":{"limit":100000,"delay":{"delay":0.2,"jitter":0.04,"correlation":0},"seed":729841708199439115,"ecn":false,"gap":0},"bytes":0,"packets":0,"drops":4,"overlimits":0,"requeues":0,"backlog":1960,"qlen":20}`
	const prio = `{"kind":"prio","handle":"1:","root":true,"options":{"bands":3},"drops":9,"backlog":0,"qlen":20}`
	const band = `{"kind":"netem","handle":"20:","parent":"1:2","options":{"limit":1000},"drops":1,"qlen":7}`
	tests := []struct {
		description string
		input       string
		expected    Sample // nil for an error
	}{
		{description: "positive: netem at the root", input: "[" + netem + "]",
			expected: Sample{"qdisc.eth0.8001.qlen": 20, "qdisc.eth0.8001.limit": 100000, "qdisc.eth0.8001.drops": 4}},
		{description: "positive: a queue per band, without the prio above them", input: "[" + prio + "," + band + "," + netem + "]",
			expected: Sample{"qdisc.eth0.20.qlen": 7, "qdisc.eth0.20.limit": 1000, "qdisc.eth0.20.drops": 1,
				"qdisc.eth0.8001.qlen": 20, "qdisc.eth0.8001.limit": 100000, "qdisc.eth0.8001.drops": 4}},
		{description: "boundary: no netem, as in most rows", input: "[" + prio + "]", expected: Sample{}},
		{description: "boundary: no qdisc", input: "[]", expected: Sample{}},
		{description: "negative: empty output", input: ""},
		{description: "negative: cut short", input: "[" + netem},
		{description: "corner: a netem without a limit cannot be judged", input: `[{"kind":"netem","handle":"8001:","options":{},"qlen":5}]`},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			got := Sample{}
			err := parseQdiscs(strings.NewReader(tt.input), "eth0", got)
			if (err == nil) != (tt.expected != nil) {
				t.Fatalf("error = %v, expected values %v", err, tt.expected)
			}
			if err == nil && !maps.Equal(got, tt.expected) {
				t.Errorf("got %v, expected %v", got, tt.expected)
			}
		})
	}
}

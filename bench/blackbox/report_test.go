package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func goodSummary() Summary {
	return Summary{
		StartUnix: 1000, EndUnix: 1120, Requests: 80000, LiveRequests: 72000, DeadRequests: 8000,
		LiveSuccess: 71928, LiveP50MS: 0.4, LiveP99MS: 2.5, LiveP999MS: 9, RTTP50MS: 0.2, RTTP99MS: 0.5,
		HTTPErrors: map[string]int{},
	}
}

func exporterSamples() []Sample {
	return []Sample{
		{"t": 990, "proc.utime_s": 1, "proc.stime_s": 1, "proc.rss_bytes": 900 << 20, "proc.fds": 9000},
		{"t": 1000, "proc.utime_s": 10, "proc.stime_s": 5, "proc.rss_bytes": 100 << 20, "proc.fds": 50,
			"exp.go_memstats_heap_inuse_bytes": 40 << 20, "exp.go_goroutines": 300, "softnet.dropped": 2},
		{"t": 1060, "proc.utime_s": 20, "proc.stime_s": 10, "proc.rss_bytes": 200 << 20, "proc.fds": 70,
			"exp.go_memstats_heap_inuse_bytes": 80 << 20, "exp.go_goroutines": 500, "softnet.dropped": 2},
		{"t": 1120, "proc.utime_s": 30, "proc.stime_s": 15, "proc.rss_bytes": 150 << 20, "proc.fds": 60,
			"exp.go_memstats_heap_inuse_bytes": 60 << 20, "exp.go_goroutines": 400, "softnet.dropped": 5},
		{"t": 1130, "proc.utime_s": 99, "proc.stime_s": 99, "proc.rss_bytes": 999 << 20, "proc.fds": 9999},
	}
}

func responderSamples(in, out float64) []Sample {
	return []Sample{
		{"t": 990, "Icmp.InEchos": 100, "Icmp.OutEchoReps": 100, "Icmp6InEchos": 100, "Icmp6OutEchoReplies": 100},
		{"t": 1130, "Icmp.InEchos": 100 + in, "Icmp.OutEchoReps": 100 + out, "Icmp6InEchos": 100 + in, "Icmp6OutEchoReplies": 100 + out},
	}
}

func TestAnalyse(t *testing.T) {
	type expected struct {
		valid  bool
		reason string // a part of it
	}
	tests := []struct {
		description string
		family      string
		summary     func(*Summary)
		exporter    []Sample
		responder   []Sample
		expected    expected
	}{
		{description: "positive: a clean run", exporter: exporterSamples(), responder: responderSamples(72000, 72000), expected: expected{valid: true}},
		{description: "positive: IPv6 uses the ICMPv6 counters", family: "6", exporter: exporterSamples(), responder: responderSamples(5, 5), expected: expected{valid: true}},
		{description: "boundary: exactly 1 % late is still valid", summary: func(s *Summary) { s.Late = 800 },
			exporter: exporterSamples(), responder: responderSamples(1, 1), expected: expected{valid: true}},
		{description: "negative: just over 1 % late", summary: func(s *Summary) { s.Late = 801 },
			exporter: exporterSamples(), responder: responderSamples(1, 1), expected: expected{reason: "driver late"}},
		{description: "negative: responder answered fewer than it received",
			exporter: exporterSamples(), responder: responderSamples(72000, 71990), expected: expected{reason: "did not answer 10"}},
		{description: "negative: no exporter samples", responder: responderSamples(1, 1), expected: expected{reason: "exporter not sampled"}},
		{description: "negative: no responder samples", exporter: exporterSamples(), expected: expected{reason: "responder not sampled"}},
		{description: "negative: no requests", summary: func(s *Summary) { s.Requests = 0 },
			exporter: exporterSamples(), responder: responderSamples(1, 1), expected: expected{reason: "no requests"}},
		{description: "corner: more replies than requests in the window is not a loss",
			exporter: exporterSamples(), responder: responderSamples(10, 11), expected: expected{valid: true}},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			sum := goodSummary()
			if tt.summary != nil {
				tt.summary(&sum)
			}
			fam := tt.family
			if fam == "" {
				fam = "4"
			}
			got := analyse(map[string]string{"FAMILY": fam}, sum, tt.exporter, tt.responder)
			if got.Valid != tt.expected.valid || !strings.Contains(got.Reason, tt.expected.reason) {
				t.Errorf("valid, reason = %t, %q; expected %t, %q", got.Valid, got.Reason, tt.expected.valid, tt.expected.reason)
			}
		})
	}
}

func TestAnalyseUsesTheMeasuredWindowOnly(t *testing.T) {
	got := analyse(map[string]string{"FAMILY": "4"}, goodSummary(), exporterSamples(), responderSamples(1, 1))
	tests := []struct {
		description string
		got         float64
		expected    float64
	}{
		{description: "user CPU is last minus first inside the window", got: got.CPUUserS, expected: 20},
		{description: "system CPU likewise", got: got.CPUSysS, expected: 10},
		{description: "CPU per probe in microseconds", got: got.CPUUSPerProbe, expected: 375},
		{description: "RSS is the largest inside the window", got: got.RSSMB, expected: 200},
		{description: "heap likewise", got: got.HeapMB, expected: 80},
		{description: "goroutines likewise", got: got.GoroutinesMax, expected: 500},
		{description: "file descriptors likewise", got: got.FDsMax, expected: 70},
		{description: "softnet drops are a difference", got: got.SoftnetDrops, expected: 3},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			if tt.got != tt.expected {
				t.Errorf("got %g, expected %g", tt.got, tt.expected)
			}
		})
	}
}

func TestReadParams(t *testing.T) {
	tests := []struct {
		description string
		input       string
		expected    map[string]string // nil for an error
	}{
		{description: "positive: plain and quoted values", input: "ROW=T1\nVARIANT=\"N-U\"\n", expected: map[string]string{"ROW": "T1", "VARIANT": "N-U"}},
		{description: "positive: comments and blank lines", input: "# x\n\nRUN=2\n", expected: map[string]string{"RUN": "2"}},
		{description: "boundary: empty value", input: "REASON=\n", expected: map[string]string{"REASON": ""}},
		{description: "boundary: empty file", input: "", expected: map[string]string{}},
		{description: "negative: line without '='", input: "ROW\n"},
		{description: "corner: value holding '='", input: "URL=a=b\n", expected: map[string]string{"URL": "a=b"}},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			got, err := readParams(strings.NewReader(tt.input))
			if (err == nil) != (tt.expected != nil) {
				t.Fatalf("error = %v, expected values %v", err, tt.expected)
			}
			if err == nil && len(got) != len(tt.expected) {
				t.Fatalf("got %v, expected %v", got, tt.expected)
			}
			for k, v := range tt.expected {
				if got[k] != v {
					t.Errorf("%s = %q, expected %q", k, got[k], v)
				}
			}
		})
	}
}

// The run directory under testdata/results was made by hand to the format
// run.sh writes.
func TestReportFromFiles(t *testing.T) {
	runs, err := loadRuns("testdata/results")
	if err != nil {
		t.Fatal(err)
	}
	var csv, md bytes.Buffer
	WriteCSV(&csv, runs)
	WriteSummary(&md, runs)
	tests := []struct {
		description string
		got         string
		expected    string
	}{
		{description: "CSV header", got: csv.String(), expected: "row,variant,run,targets,"},
		{description: "CSV line of the valid run", got: csv.String(),
			expected: "T1,E,1,1000,15,0,0,0,4,0,8,8000,100.000,0.000,0,0.400,2.500,9.000,0.200,0.500,2.00,1.00,375.0,200.0,80.0,500,70,0,0.00,true,,abc1234,def5678"},
		{description: "CSV line of the run with no driver summary", got: csv.String(), expected: ",false,no driver summary,"},
		{description: "summary line for the valid run", got: md.String(), expected: "| T1 | E | 1 of 1 | 100.00 | 0.40 | 2.5 | 375 | 200 | 70 |  |"},
		{description: "summary line for the invalid run", got: md.String(), expected: "| T1 | N-U | 0 of 1 | | | | | | | no driver summary |"},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			if !strings.Contains(tt.got, tt.expected) {
				t.Errorf("output lacks %q:\n%s", tt.expected, tt.got)
			}
		})
	}
}

func TestLoadRunsNegative(t *testing.T) {
	tests := []struct {
		description string
		setup       func(dir string)
		expected    string // part of the error
	}{
		{description: "negative: no run directories", setup: func(string) {}, expected: "no run directories"},
		{description: "negative: params file does not parse", setup: func(dir string) {
			_ = os.WriteFile(filepath.Join(dir, fileParams), []byte("broken\n"), 0o644)
		}, expected: "no '='"},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			dir := t.TempDir()
			tt.setup(dir)
			_, err := loadRuns(dir)
			if err == nil || !strings.Contains(err.Error(), tt.expected) {
				t.Errorf("error = %v, expected it to contain %q", err, tt.expected)
			}
		})
	}
	if _, err := loadRuns("testdata/does-not-exist"); err == nil {
		t.Error("negative: a missing root gave no error")
	}
}

func TestWithAbort(t *testing.T) {
	type expected struct {
		valid  bool
		reason string
	}
	tests := []struct {
		description string
		in          RunResult
		note        string
		expected    expected
	}{
		{description: "positive: no note leaves a valid run alone", in: RunResult{Valid: true}, expected: expected{valid: true}},
		{description: "negative: a note makes the run invalid", in: RunResult{Valid: true}, note: "exporter killed\n", expected: expected{reason: "exporter killed"}},
		{description: "boundary: a note of white space only is no note", in: RunResult{Valid: true}, note: " \n", expected: expected{valid: true}},
		{description: "corner: the note replaces another reason", in: RunResult{Reason: "driver late"}, note: "exporter killed", expected: expected{reason: "exporter killed"}},
		{description: "corner: no note keeps another reason", in: RunResult{Reason: "driver late"}, expected: expected{reason: "driver late"}},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			got := withAbort(tt.in, tt.note)
			if got.Valid != tt.expected.valid || got.Reason != tt.expected.reason {
				t.Errorf("valid, reason = %t, %q; expected %t, %q", got.Valid, got.Reason, tt.expected.valid, tt.expected.reason)
			}
		})
	}
}

func TestWriteSummaryLeavesOutProfiledRuns(t *testing.T) {
	run := func(profiled string, cpu float64) RunResult {
		return RunResult{Params: map[string]string{"ROW": "T6", "VARIANT": "E", "PROFILED": profiled}, Valid: true, CPUUSPerProbe: cpu}
	}
	tests := []struct {
		description string
		runs        []RunResult
		expected    string
		absent      string
	}{
		{description: "positive: plain runs are counted", runs: []RunResult{run("0", 100), run("0", 300)}, expected: "| T6 | E | 2 of 2 |"},
		{description: "negative: a profiled run is not counted", runs: []RunResult{run("0", 100), run("1", 900)}, expected: "| T6 | E | 1 of 1 |"},
		{description: "boundary: only profiled runs gives no line", runs: []RunResult{run("1", 900)}, expected: "| row |", absent: "T6"},
		{description: "corner: a run with no PROFILED value is counted", runs: []RunResult{run("", 100)}, expected: "| T6 | E | 1 of 1 |"},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			var md bytes.Buffer
			WriteSummary(&md, tt.runs)
			if !strings.Contains(md.String(), tt.expected) || (tt.absent != "" && strings.Contains(md.String(), tt.absent)) {
				t.Errorf("expected %q and not %q in:\n%s", tt.expected, tt.absent, md.String())
			}
		})
	}
}

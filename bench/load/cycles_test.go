package main

import (
	"encoding/json"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func TestCyclesMeasureS(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("no bash")
	}
	tests := []struct {
		description string
		args        []string // on, off, cycles
		expected    string   // empty: an error
	}{
		{"positive: 3 cycles of 60 / 60 s", []string{"60", "60", "3"}, "360"},
		{"positive: the soak, 120 of them", []string{"60", "60", "120"}, "14400"},
		{"boundary: 1 cycle of 1 / 1 s", []string{"1", "1", "1"}, "2"},
		{"corner: on and off differ", []string{"10", "30", "2"}, "80"},
		{"negative: 0 cycles", []string{"60", "60", "0"}, ""},
		{"negative: no light load", []string{"60", "0", "3"}, ""},
		{"negative: below 0", []string{"-60", "60", "3"}, ""},
		{"negative: an empty setting", []string{"60", "", "3"}, ""},
		{"negative: a missing setting", []string{"60", "60"}, ""},
		{"negative: not a number", []string{"60s", "60", "3"}, ""},
		{"corner: a leading 0, which bash takes as octal", []string{"010", "60", "3"}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			args := append([]string{"-c", `source ./lib.sh; n="$(cycles_measure_s "$@")"; echo "$n"`, "bash"}, tt.args...)
			out, err := exec.Command(bash, args...).Output()
			if got := strings.TrimSpace(string(out)); got != tt.expected || (err == nil) != (tt.expected != "") {
				t.Errorf("%q, err %v; expected %q", got, err, tt.expected)
			}
		})
	}
}

func TestReached(t *testing.T) {
	changes := []SocketChange{{T: -3, N: 2}, {T: -2, N: 1}, {T: 10.5, N: 2}, {T: 11, N: 4}, {T: 40, N: 1}}
	tests := []struct {
		description string
		from, to    float64
		want        int
		expected    float64
	}{
		{"positive: 2 sockets", 10, 30, 2, 0.5},
		{"positive: 4 sockets", 10, 30, 4, 1},
		{"positive: it has them already", 11.5, 30, 4, 0},
		{"negative: never", 12, 30, 1, math.Inf(1)},
		{"boundary: the change comes at the start", 11, 30, 4, 0},
		{"boundary: the change comes at the end", 12, 40, 1, math.Inf(1)},
		{"corner: before all changes there is 1", -5, 0, 1, 0},
		{"corner: only the last change of the warm-up counts", 0, 5, 1, 0},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			if got := reached(changes, tt.from, tt.to, func(n int) bool { return n == tt.want }); got != tt.expected {
				t.Errorf("%g, expected %g", got, tt.expected)
			}
		})
	}
}

// madeCycles is a run of n good cycles of on / off seconds, after 10 s of warm-up.
type madeCycles struct {
	on, off, n int
	params     map[string]string
	sum        Summary
	samples    []Sample
}

func makeCycles(on, off, n int) *madeCycles {
	m := &madeCycles{on: on, off: off, n: n, params: map[string]string{
		"SPECIAL": "cycles", "AUTO_SOCKETS": "4",
		"BURST_ON_S": strconv.Itoa(on), "BURST_OFF_S": strconv.Itoa(off), "CYCLES": strconv.Itoa(n),
	}}
	const start, warm = 1000, 10
	m.sum = Summary{StartUnix: start, WarmEndUnix: start + warm, LiveSuccessPct: 100, Sockets: &SocketUse{}}
	m.sum.MeasEndUnix = m.sum.WarmEndUnix + float64(n*(on+off))
	for sec := range warm + n*(on+off) + 1 {
		m.sum.PerSecondSent = append(m.sum.PerSecondSent, 100000)
		m.sum.PerSecondOK = append(m.sum.PerSecondOK, 100000)
		m.samples = append(m.samples, Sample{
			"t": start + float64(sec) + 0.5, "proc.rss_bytes": 100 << 20, "proc.fds": 9, "exp.go_goroutines": 10012,
		})
	}
	for i := range n {
		m.setChanges(i, 0.1, 0.5, float64(on)+10, float64(on)+20)
	}
	return m
}

// setChanges makes cycle i (from 0) go to 2, 4, 2 and 1 sockets at these times.
func (m *madeCycles) setChanges(i int, at ...float64) {
	from := float64(i * (m.on + m.off))
	to := from + float64(m.on+m.off)
	c := slices.DeleteFunc(m.sum.Sockets.Changes, func(c SocketChange) bool { return c.T >= from && c.T < to })
	for k, t := range at {
		c = append(c, SocketChange{T: from + t, N: []int{2, 4, 2, 1}[k]})
	}
	slices.SortFunc(c, func(a, b SocketChange) int {
		if a.T < b.T {
			return -1
		}
		return 1
	})
	m.sum.Sockets.Changes = c
}

// more adds v to a value of all samples from cycle i on.
func (m *madeCycles) more(i int, key string, v float64) {
	for _, s := range m.samples {
		if s["t"] >= m.sum.WarmEndUnix+float64(i*(m.on+m.off)) {
			s[key] += v
		}
	}
}

func TestCycles(t *testing.T) {
	quick := func(change func(m *madeCycles)) func() *madeCycles {
		return func() *madeCycles { m := makeCycles(60, 60, 3); change(m); return m }
	}
	soak := func(change func(m *madeCycles)) func() *madeCycles {
		return func() *madeCycles { m := makeCycles(60, 60, 30); change(m); return m }
	}
	extra := func(m *madeCycles, n int) { // n changes more in cycle 2, in its burst
		for k := range n {
			m.sum.Sockets.Changes = append(m.sum.Sockets.Changes, SocketChange{T: 150 + float64(k), N: 2 + 2*(k%2)})
		}
		slices.SortFunc(m.sum.Sockets.Changes, func(a, b SocketChange) int { return int(100 * (a.T - b.T)) })
	}
	tests := []struct {
		description string
		run         func() *madeCycles
		expected    []string // a part of each fault, in order; none: passes
	}{
		{"positive: 3 good cycles", quick(func(*madeCycles) {}), nil},
		{"positive: a soak without drift", soak(func(*madeCycles) {}), nil},
		{"negative: cycle 2 is not back at 1", quick(func(m *madeCycles) { m.setChanges(1, 0.1, 0.5, 70) }), []string{"cycle 2: 1 socket never"}},
		{"negative: cycle 2 never grew", quick(func(m *madeCycles) { m.setChanges(1) }), []string{"cycle 2: 2 sockets never", "cycle 2: all sockets never"}},
		{"negative: 99.8 % in cycle 3", quick(func(m *madeCycles) {
			for sec := 10 + 240; sec < 10+360; sec++ {
				m.sum.PerSecondOK[sec] = 99800
			}
		}), []string{"cycle 3: success 99.8"}},
		{"negative: one descriptor more", soak(func(m *madeCycles) { m.more(15, "proc.fds", 1) }), []string{"leak: 9 descriptors at first, 10"}},
		{"negative: 11 % more memory", soak(func(m *madeCycles) { m.more(15, "proc.rss_bytes", 11<<20) }), []string{"leak: 100.0 MiB at first, 111.0"}},
		{"negative: 11 goroutines more", soak(func(m *madeCycles) { m.more(15, "exp.go_goroutines", 11) }), []string{"leak: 10012 goroutines at first, 10023"}},
		{"negative: 1.1 s slower down, though in time", soak(func(m *madeCycles) {
			for i := 15; i < 30; i++ {
				m.setChanges(i, 0.1, 0.5, 70, 81.1)
			}
		}), []string{"drift: 1 socket took 20.00 s at first and 21.10 s"}},
		{"boundary: 10 % more memory, 10 goroutines more, 1 s slower", soak(func(m *madeCycles) {
			m.more(15, "proc.rss_bytes", 10<<20)
			m.more(15, "exp.go_goroutines", 10)
			for i := 15; i < 30; i++ {
				m.setChanges(i, 0.1, 0.5, 70, 81)
			}
		}), nil},
		{"boundary: up after 2 s, full after 5 s", quick(func(m *madeCycles) { m.setChanges(0, 2, 5, 70, 80) }), nil},
		{"boundary: just after", quick(func(m *madeCycles) { m.setChanges(0, 2.01, 5.01, 70, 80) }), []string{"cycle 1: 2 sockets 2.01 s", "cycle 1: all sockets 5.01 s"}},
		{"boundary: at 1 after 25 s", quick(func(m *madeCycles) { m.setChanges(2, 0.1, 0.5, 70, 85) }), nil},
		{"boundary: at 1 just after 25 s", quick(func(m *madeCycles) { m.setChanges(2, 0.1, 0.5, 70, 85.01) }), []string{"cycle 3: 1 socket 25.01 s"}},
		{"boundary: 6 changes", quick(func(m *madeCycles) { extra(m, 2) }), nil},
		{"boundary: 7 changes", quick(func(m *madeCycles) { extra(m, 3) }), []string{"cycle 2: 7 changes, want at most 6"}},
		{"boundary: 99.99 % in the run", quick(func(m *madeCycles) { m.sum.LiveSuccessPct = 100 * 35996400.0 / 36000000 }), nil},
		{"boundary: just below", quick(func(m *madeCycles) { m.sum.LiveSuccessPct = 100 * 35996399.0 / 36000000 }), []string{"run: success"}},
		{"corner: 2 sockets when the burst begins, then 4", quick(func(m *madeCycles) {
			m.sum.Sockets.Changes = []SocketChange{{-5, 2}, {3, 4}, {70, 2}, {80, 1}, {120.1, 2}, {120.5, 4}, {190, 2}, {200, 1}, {240.1, 2}, {240.5, 4}, {310, 2}, {320, 1}}
		}), nil},
		{"corner: 2 sockets when the burst begins, and never 4", quick(func(m *madeCycles) {
			m.sum.Sockets.Changes = append([]SocketChange{{-5, 2}, {80, 1}}, m.sum.Sockets.Changes[4:]...)
		}), []string{"cycle 1: all sockets never"}},
		{"corner: flapping, never back at 1", func() *madeCycles {
			m := makeCycles(10, 10, 30)
			m.sum.Sockets.Changes = []SocketChange{{0.1, 2}, {0.5, 4}}
			return m
		}, nil},
		{"corner: 24 cycles have no rules for drift and leaks", func() *madeCycles {
			m := makeCycles(60, 60, 24)
			m.more(12, "proc.fds", 1)
			return m
		}, nil},
		{"corner: a leak that ends in the first cycle", soak(func(m *madeCycles) { m.more(1, "proc.fds", 5) }), nil},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			m := tt.run()
			got, err := cyclesOf(RunResult{Params: m.params, Summary: m.sum}, m.samples)
			if err != nil {
				t.Fatal(err)
			}
			if len(got.cycles) != m.n {
				t.Errorf("%d cycles, expected %d", len(got.cycles), m.n)
			}
			faults := got.faults(defaultLimits)
			if !slices.EqualFunc(faults, tt.expected, strings.HasPrefix) {
				t.Errorf("faults %q, expected %q", faults, tt.expected)
			}
		})
	}
}

func TestCycleLimits(t *testing.T) {
	tests := []struct {
		description string
		change      func(m *madeCycles)
		expected    []string // as in TestCycles
		limits      cycleLimits
	}{
		{"positive: 0.1 s with a limit of 0.25 s", func(*madeCycles) {}, nil, cycleLimits{0.25, 5}},
		{"negative: 0.5 s in cycle 2 with a limit of 0.25 s", func(m *madeCycles) { m.setChanges(1, 0.5, 0.6, 70, 80) }, []string{"cycle 2: 2 sockets 0.50 s after the burst began, want at most 0.25 s"}, cycleLimits{0.25, 5}},
		{"boundary: exactly 0.25 s", func(m *madeCycles) { m.setChanges(1, 0.25, 0.6, 70, 80) }, nil, cycleLimits{0.25, 5}},
		{"boundary: just after 0.25 s", func(m *madeCycles) { m.setChanges(1, 0.26, 0.6, 70, 80) }, []string{"cycle 2: 2 sockets 0.26 s"}, cycleLimits{0.25, 5}},
		{"corner: no rule for all sockets, and never at 4", func(m *madeCycles) {
			m.sum.Sockets.Changes = append([]SocketChange{{-5, 2}, {80, 1}}, m.sum.Sockets.Changes[4:]...)
		}, nil, cycleLimits{up: 2}},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			m := makeCycles(60, 60, 3)
			tt.change(m)
			got, err := cyclesOf(RunResult{Params: m.params, Summary: m.sum}, m.samples)
			if err != nil {
				t.Fatal(err)
			}
			if faults := got.faults(tt.limits); !slices.EqualFunc(faults, tt.expected, strings.HasPrefix) {
				t.Errorf("faults %q, expected %q", faults, tt.expected)
			}
		})
	}
}

func TestCyclesErrors(t *testing.T) {
	tests := []struct {
		description string
		change      func(m *madeCycles)
		expected    string
	}{
		{"corner: a run without cycles", func(m *madeCycles) { m.params["SPECIAL"] = "burst" }, "not a run in cycles"},
		{"corner: no samples", func(m *madeCycles) { m.samples = nil }, "cycle 1: no sample"},
		{"corner: the samples end early", func(m *madeCycles) { m.samples = m.samples[:300] }, "cycle 3: no sample"},
		{"corner: samples without descriptors", func(m *madeCycles) {
			for _, s := range m.samples {
				delete(s, "proc.fds")
			}
		}, "cycle 1: no proc.fds"},
		{"corner: a fixed number of sockets", func(m *madeCycles) { delete(m.params, "AUTO_SOCKETS") }, "AUTO_SOCKETS"},
		{"corner: an engine that does not tell", func(m *madeCycles) { m.sum.Sockets = nil }, "did not tell"},
		{"boundary: a second is missing", func(m *madeCycles) { m.sum.PerSecondOK = m.sum.PerSecondOK[:369] }, "369 seconds, want 370"},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			m := makeCycles(60, 60, 3)
			tt.change(m)
			_, err := cyclesOf(RunResult{Params: m.params, Summary: m.sum}, m.samples)
			if err == nil || !strings.Contains(err.Error(), tt.expected) {
				t.Errorf("err %v, expected %q", err, tt.expected)
			}
		})
	}
}

func TestMaxChanges(t *testing.T) {
	tests := []struct {
		description string
		on          float64
		expected    int
	}{
		{"positive: quick", 60, 6},
		{"positive: long phases", 300, 10},
		{"negative: flapping, no trial", 10, 4},
		{"boundary: just below the first trial", 29, 4},
		{"boundary: the first trial", 30, 6},
		{"boundary: the second trial", 90, 8},
		{"boundary: the third trial", 210, 10},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			if got := maxChanges(tt.on); got != tt.expected {
				t.Errorf("%d, expected %d", got, tt.expected)
			}
		})
	}
}

// TestCmdCycles checks the command on the files of made-up runs.
func TestCmdCycles(t *testing.T) {
	write := func(t *testing.T, m *madeCycles) string {
		t.Helper()
		dir := t.TempDir()
		var env, lines strings.Builder
		for k, v := range m.params {
			env.WriteString(k + "=" + v + "\n")
		}
		for _, s := range m.samples {
			b, err := json.Marshal(s)
			if err != nil {
				t.Fatal(err)
			}
			lines.WriteString(string(b) + "\n")
		}
		sum, err := json.Marshal(m.sum)
		if err != nil {
			t.Fatal(err)
		}
		for name, b := range map[string]string{"params.env": env.String(), "summary.json": string(sum), "collect-engine.jsonl": lines.String()} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(b), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return dir
	}
	good := func() *madeCycles {
		m := makeCycles(60, 60, 3)
		m.sum.Live = Counts{Pings: 100, Packets: 1200, OK: 1200}
		for i, s := range m.samples {
			s["proc.utime_s"], s["proc.stime_s"] = float64(i), float64(i)
		}
		return m
	}
	tests := []struct {
		description string
		run         func() *madeCycles // nil: no argument
		flags       []string
		lines       int
		verdict     string
		expected    string // the error; empty for none
	}{
		{"positive: a good run", good, nil, 4, "passes, 3 cycles", ""},
		{"negative: a run that breaks a rule", func() *madeCycles { m := good(); m.setChanges(1, 0.1, 0.5, 70); return m }, nil, 4, "FAILS: cycle 2: 1 socket never", "1 of 1 runs fail"},
		{"negative: a run that is not valid", func() *madeCycles { m := good(); m.sum.Live.Pings = 0; return m }, nil, 4, "FAILS: not valid", "1 of 1 runs fail"},
		{"corner: a run without cycles", func() *madeCycles { m := good(); m.params["SPECIAL"] = ""; return m }, nil, 1, "", "not a run in cycles"},
		{"negative: a limit that the run breaks", good, []string{"-up", "50ms"}, 4, "FAILS: cycle 1: 2 sockets 0.10 s", "1 of 1 runs fail"},
		{"negative: a limit below 0", good, []string{"-up", "-1s"}, 0, "", "want none below 0"},
		{"negative: not a time", good, []string{"-full", "5"}, 0, "invalid value", "invalid value"},
		{"boundary: no run", nil, nil, 0, "", "usage"},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			args := tt.flags
			if tt.run != nil {
				args = append(args, write(t, tt.run()))
			}
			var out, verdicts strings.Builder
			err := cmdCycles(args, &out, &verdicts)
			if (err == nil) != (tt.expected == "") || err != nil && !strings.Contains(err.Error(), tt.expected) {
				t.Errorf("err %v, expected %q", err, tt.expected)
			}
			if n := strings.Count(out.String(), "\n"); n != tt.lines {
				t.Errorf("%d lines, expected %d:\n%s", n, tt.lines, out.String())
			}
			if !strings.Contains(verdicts.String(), tt.verdict) || tt.verdict == "" && verdicts.Len() > 0 {
				t.Errorf("verdict %q, expected %q", verdicts.String(), tt.verdict)
			}
		})
	}
}

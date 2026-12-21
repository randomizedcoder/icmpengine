package main

import (
	"bytes"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestBandOf(t *testing.T) {
	tests := []struct {
		description string
		addr        string
		expected    int
	}{
		{description: "positive: IPv4, low bits 3", addr: "10.20.0.3", expected: 3},
		{description: "positive: IPv6, low bits 5", addr: "fd20:20::5", expected: 5},
		{description: "boundary: first address of the IPv4 range", addr: "10.20.0.0", expected: 0},
		{description: "boundary: last address of the IPv4 range", addr: "10.20.255.255", expected: 7},
		{description: "boundary: first address of the IPv6 range", addr: "fd20:20::", expected: 0},
		{description: "boundary: band wraps after 7", addr: "10.20.0.8", expected: 0},
		{description: "corner: only the last byte counts", addr: "10.20.7.16", expected: 0},
		{description: "corner: IPv6 address 65,535 of the range", addr: "fd20:20::ffff", expected: 7},
		{description: "negative: the zero address has no band of its own", addr: "", expected: 0},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			var a netip.Addr
			if tt.addr != "" {
				a = netip.MustParseAddr(tt.addr)
			}
			if got := bandOf(a); got != tt.expected {
				t.Errorf("bandOf(%s) = %d, expected %d", tt.addr, got, tt.expected)
			}
		})
	}
}

func TestBuildTargetsSpreadsBandsEvenly(t *testing.T) {
	tests := []struct {
		description string
		n, deadPct  int
		expected    int // live targets in each band
	}{
		{description: "positive: 1,000 live targets", n: 1000, expected: 125},
		{description: "positive: 65,536 live targets", n: 65536, expected: 8192},
		{description: "boundary: one target per band", n: 8, expected: 1},
		{description: "corner: half dead, live targets are numbered on their own", n: 1600, deadPct: 50, expected: 100},
	}
	live, dead := netip.MustParsePrefix("10.20.0.0/16"), netip.MustParsePrefix("10.21.0.0/16")
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			targets, err := buildTargets(live, dead, tt.n, tt.deadPct)
			if err != nil {
				t.Fatal(err)
			}
			var got [mixBands]int
			for _, tg := range targets {
				if !tg.Dead {
					got[tg.Band]++
				}
			}
			for band, n := range got {
				if n != tt.expected {
					t.Errorf("band %d has %d live targets, expected %d", band, n, tt.expected)
				}
			}
		})
	}
}

func TestFindMix(t *testing.T) {
	tests := []struct {
		description string
		name        string
		expected    []Band // first and last band; nil for no such mix
	}{
		{description: "positive: internet", name: mixInternet,
			expected: []Band{{DelayMS: 20, JitterMS: 3, LossPct: 2}, {DelayMS: 200, JitterMS: 30, LossPct: 2}}},
		{description: "negative: unknown name", name: "moon"},
		{description: "negative: empty name", name: ""},
		{description: "corner: names are case sensitive", name: "Internet"},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			got, ok := FindMix(tt.name)
			if ok != (tt.expected != nil) {
				t.Fatalf("found = %t, expected %t", ok, tt.expected != nil)
			}
			if !ok {
				return
			}
			if len(got) != mixBands {
				t.Fatalf("%d bands, expected %d", len(got), mixBands)
			}
			if got[0] != tt.expected[0] || got[mixBands-1] != tt.expected[1] {
				t.Errorf("first and last band = %+v, %+v; expected %+v", got[0], got[mixBands-1], tt.expected)
			}
			for i, b := range got {
				if pct := 100 * b.JitterMS / b.DelayMS; pct < 10 || pct > 20 {
					t.Errorf("band %d: jitter is %d %% of the delay, expected 10-20 %%", i, pct)
				}
			}
		})
	}
}

func TestWriteMix(t *testing.T) {
	tests := []struct {
		description string
		bands       []Band
		expected    string
	}{
		{description: "positive: two bands", bands: []Band{{20, 3, 2}, {200, 30, 0.5}}, expected: "0 20 3 2\n1 200 30 0.5\n"},
		{description: "boundary: no loss", bands: []Band{{20, 3, 0}}, expected: "0 20 3 0\n"},
		{description: "negative: no bands", bands: nil, expected: ""},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			var b bytes.Buffer
			WriteMix(&b, tt.bands)
			if b.String() != tt.expected {
				t.Errorf("got %q, expected %q", b.String(), tt.expected)
			}
		})
	}
}

func TestRowValidateMix(t *testing.T) {
	tests := []struct {
		description string
		change      func(*Row)
		expected    bool // valid
	}{
		{description: "positive: internet mix", change: func(r *Row) { r.Mix = mixInternet }, expected: true},
		{description: "positive: internet mix with dead targets", change: func(r *Row) { r.Mix, r.DeadPct = mixInternet, 10 }, expected: true},
		{description: "negative: unknown mix", change: func(r *Row) { r.Mix = "moon" }, expected: false},
		{description: "negative: mix with a delay of its own", change: func(r *Row) { r.Mix, r.DelayMS = mixInternet, 20 }, expected: false},
		{description: "negative: mix with loss of its own", change: func(r *Row) { r.Mix, r.LossPct = mixInternet, 1 }, expected: false},
		{description: "corner: mix with jitter but no delay", change: func(r *Row) { r.Mix, r.JitterMS = mixInternet, 1 }, expected: false},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			r := base("Z", "a row", "a result")
			tt.change(&r)
			if got := r.Validate() == nil; got != tt.expected {
				t.Errorf("valid = %t, expected %t (%v)", got, tt.expected, r.Validate())
			}
		})
	}
}

func TestRowWriteEnvMix(t *testing.T) {
	tests := []struct {
		description string
		id          string
		expected    string
	}{
		{description: "positive: mix row", id: "N1-10k", expected: "MIX=internet\n"},
		{description: "positive: mix row with dead targets", id: "N2-65k", expected: "MIX=internet\n"},
		{description: "negative: a row without a mix has an empty value", id: "T3", expected: "MIX=\n"},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			r, ok := FindRow(tt.id)
			if !ok {
				t.Fatalf("no row %s", tt.id)
			}
			var b bytes.Buffer
			r.WriteEnv(&b)
			if !strings.Contains(b.String(), tt.expected) {
				t.Errorf("%q is not in %q", tt.expected, b.String())
			}
		})
	}
}

func TestAggregatorBands(t *testing.T) {
	const measured = 2 * time.Second // a time after the warm-up
	cfg := &DriveConfig{Warmup: time.Second, Targets: []Target{
		{Addr: "live band 0", Band: 0}, {Addr: "live band 3", Band: 3}, {Addr: "dead band 3", Band: 3, Dead: true},
		{Addr: "live band 7", Band: 7},
	}}
	ok := func(target int, rttMS float64) result {
		return result{due: measured, target: target, status: http.StatusOK, success: true, rtt: rttMS / 1000, hasRTT: true}
	}
	a := &aggregator{cfg: cfg}
	for _, r := range []result{
		ok(0, 20), ok(0, 22), ok(0, 24),
		ok(1, 80),
		{due: measured, target: 1, status: http.StatusOK},                         // probe failed
		{due: measured, target: 1, errKind: "timeout"},                            // no answer from the exporter
		{due: measured, target: 2, status: http.StatusOK},                         // dead target
		{target: 3, status: http.StatusOK, success: true, rtt: 0.2, hasRTT: true}, // in the warm-up
	} {
		a.add(r)
	}
	got := a.summary().Bands

	tests := []struct {
		description string
		band        int
		expected    BandSummary
	}{
		{description: "positive: all probes of the band succeeded", band: 0,
			expected: BandSummary{Band: 0, Requests: 3, Success: 3, RTTP50MS: 22, RTTP99MS: 24}},
		{description: "negative: failed probes and HTTP errors count as requests only", band: 3,
			expected: BandSummary{Band: 3, Requests: 3, Success: 1, RTTP50MS: 80, RTTP99MS: 80}},
		{description: "boundary: a band with no targets", band: 5,
			expected: BandSummary{Band: 5, RTTP50MS: -1, RTTP99MS: -1}},
		{description: "corner: a band with requests in the warm-up only", band: 7,
			expected: BandSummary{Band: 7, RTTP50MS: -1, RTTP99MS: -1}},
	}
	if len(got) != mixBands {
		t.Fatalf("%d bands, expected %d", len(got), mixBands)
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			g := got[tt.band]
			near := func(a, b float64) bool { return a-b < 0.5 && b-a < 0.5 }
			if g.Band != tt.expected.Band || g.Requests != tt.expected.Requests || g.Success != tt.expected.Success ||
				!near(g.RTTP50MS, tt.expected.RTTP50MS) || !near(g.RTTP99MS, tt.expected.RTTP99MS) {
				t.Errorf("got %+v, expected %+v", g, tt.expected)
			}
		})
	}
}

func TestBandSuccessPct(t *testing.T) {
	tests := []struct {
		description string
		band        BandSummary
		expected    float64
	}{
		{description: "positive: 98 of 100", band: BandSummary{Requests: 100, Success: 98}, expected: 98},
		{description: "boundary: all", band: BandSummary{Requests: 5, Success: 5}, expected: 100},
		{description: "negative: none", band: BandSummary{Requests: 5}, expected: 0},
		{description: "corner: no requests", band: BandSummary{}, expected: 0},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			if got := tt.band.SuccessPct(); got != tt.expected {
				t.Errorf("got %g, expected %g", got, tt.expected)
			}
		})
	}
}

// mixSummary returns per-band results that fit the internet mix exactly.
func mixSummary() []BandSummary {
	bands, _ := FindMix(mixInternet)
	out := make([]BandSummary, 0, len(bands))
	for i, b := range bands {
		out = append(out, BandSummary{Band: i, Requests: 100, Success: 98, RTTP50MS: float64(b.DelayMS)})
	}
	return out
}

func TestCheckMix(t *testing.T) {
	tests := []struct {
		description string
		mix         string
		change      func([]BandSummary) []BandSummary
		expected    string // part of the reason; empty for a fit
	}{
		{description: "positive: every band at its delay", mix: mixInternet},
		{description: "boundary: 10 % above the delay still fits", mix: mixInternet,
			change: func(b []BandSummary) []BandSummary { b[0].RTTP50MS = 22; return b }},
		{description: "boundary: 10 % below the delay still fits", mix: mixInternet,
			change: func(b []BandSummary) []BandSummary { b[7].RTTP50MS = 180; return b }},
		{description: "negative: just over 10 % above", mix: mixInternet, expected: "band 0: RTT p50 22.1 ms, netem delay 20 ms",
			change: func(b []BandSummary) []BandSummary { b[0].RTTP50MS = 22.1; return b }},
		{description: "negative: delay not applied at all", mix: mixInternet, expected: "band 4: RTT p50 0.2 ms",
			change: func(b []BandSummary) []BandSummary { b[4].RTTP50MS = 0.2; return b }},
		{description: "negative: unknown mix", mix: "moon", expected: `no mix "moon"`},
		{description: "negative: summary from a driver without bands", mix: mixInternet, expected: "0 bands",
			change: func([]BandSummary) []BandSummary { return nil }},
		{description: "corner: a band without a successful probe is not judged", mix: mixInternet,
			change: func(b []BandSummary) []BandSummary { b[2].Success, b[2].RTTP50MS = 0, -1; return b }},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			bands := mixSummary()
			if tt.change != nil {
				bands = tt.change(bands)
			}
			got := checkMix(tt.mix, bands)
			if (tt.expected == "") != (got == "") || !strings.Contains(got, tt.expected) {
				t.Errorf("reason = %q, expected %q", got, tt.expected)
			}
		})
	}
}

func TestAnalyseMix(t *testing.T) {
	tests := []struct {
		description string
		mix         string
		bands       []BandSummary
		expected    bool // valid
	}{
		{description: "positive: mix row whose bands fit", mix: mixInternet, bands: mixSummary(), expected: true},
		{description: "positive: no mix, bands are not looked at", mix: "", bands: nil, expected: true},
		{description: "negative: mix row without band results", mix: mixInternet, bands: nil, expected: false},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			sum := goodSummary()
			sum.Bands = tt.bands
			got := analyse(map[string]string{"FAMILY": "4", "MIX": tt.mix}, sum, exporterSamples(), responderSamples(1, 1))
			if got.Valid != tt.expected {
				t.Errorf("valid = %t (%s), expected %t", got.Valid, got.Reason, tt.expected)
			}
		})
	}
}

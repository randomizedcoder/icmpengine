package main

import (
	"errors"
	"net/netip"
	"testing"
)

func TestBuildTargets(t *testing.T) {
	p := netip.MustParsePrefix
	type want struct {
		n        int
		first    string // first target's address
		last     string // last target's address
		inPrefix []string
		dead     int
		perPfx   map[string]int // targets per live prefix
		second   string         // second target's address, for interleaving
	}
	tests := []struct {
		description string
		live        []netip.Prefix
		dead        netip.Prefix
		n, deadPct  int
		family      int
		expected    *want // nil for an error
		expectedErr error // checked with errors.Is when set
	}{
		{
			description: "positive: 1000 targets from a /22, all distinct and inside it",
			live:        []netip.Prefix{p("10.20.0.0/22")}, n: 1000, family: 4,
			expected: &want{n: 1000, first: "10.20.0.0", last: "10.20.3.231", inPrefix: []string{"10.20.0.0/22"}},
		},
		{
			description: "positive: two prefixes share the targets 50/50, interleaved",
			live:        []netip.Prefix{p("10.20.0.0/16"), p("10.30.0.0/16")}, n: 1000, family: 4,
			expected: &want{n: 1000, first: "10.20.0.0", second: "10.30.0.0", last: "10.30.1.243",
				perPfx: map[string]int{"10.20.0.0/16": 500, "10.30.0.0/16": 500}},
		},
		{
			description: "positive: 10 % dead, from the dead prefix",
			live:        []netip.Prefix{p("10.20.0.0/16")}, dead: p("10.21.0.0/16"), n: 100, deadPct: 10, family: 4,
			expected: &want{n: 100, dead: 10, perPfx: map[string]int{"10.20.0.0/16": 90}},
		},
		{
			description: "positive: dual stack takes from both families in turn",
			live:        []netip.Prefix{p("10.20.0.0/16"), p("fd20:20::/64")}, n: 4, family: 46,
			expected: &want{n: 4, first: "10.20.0.0", second: "fd20:20::", last: "fd20:20::1"},
		},
		{
			description: "boundary: a /16 holds exactly 65536, first and last address included",
			live:        []netip.Prefix{p("10.20.0.0/16")}, n: 65536, family: 4,
			expected: &want{n: 65536, first: "10.20.0.0", last: "10.20.255.255"},
		},
		{
			description: "boundary: zero targets",
			live:        []netip.Prefix{p("10.20.0.0/16")}, n: 0, family: 4,
			expected: &want{n: 0},
		},
		{
			description: "negative: more targets than the prefix holds",
			live:        []netip.Prefix{p("10.20.0.0/24")}, n: 257, family: 4,
			expectedErr: ErrRangeTooSmall,
		},
		{
			description: "negative: IPv6 prefix with family 4",
			live:        []netip.Prefix{p("fd20:20::/64")}, n: 10, family: 4,
		},
		{
			description: "negative: family 46 with one family only",
			live:        []netip.Prefix{p("10.20.0.0/16")}, n: 10, family: 46,
		},
		{
			description: "negative: negative count",
			live:        []netip.Prefix{p("10.20.0.0/16")}, n: -1, family: 4,
		},
		{
			description: "negative: dead share without a dead prefix",
			live:        []netip.Prefix{p("10.20.0.0/16")}, n: 10, deadPct: 10, family: 4,
		},
		{
			description: "corner: IPv6 /64 with 65536 targets does not overflow",
			live:        []netip.Prefix{p("fd20:20::/64")}, n: 65536, family: 6,
			expected: &want{n: 65536, first: "fd20:20::", last: "fd20:20::ffff"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			got, err := buildTargets(tt.live, tt.dead, tt.n, tt.deadPct, tt.family)
			if tt.expected == nil {
				if err == nil {
					t.Fatalf("expected an error, got %d targets", len(got))
				}
				if tt.expectedErr != nil && !errors.Is(err, tt.expectedErr) {
					t.Fatalf("error = %v, expected %v", err, tt.expectedErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("error = %v", err)
			}
			w := tt.expected
			if len(got) != w.n {
				t.Fatalf("%d targets, expected %d", len(got), w.n)
			}
			seen := map[netip.Addr]bool{}
			dead := 0
			per := map[string]int{}
			for _, tg := range got {
				if seen[tg.Addr] {
					t.Fatalf("duplicate target %s", tg.Addr)
				}
				seen[tg.Addr] = true
				if tg.Dead {
					dead++
					if !tt.dead.Contains(tg.Addr) {
						t.Errorf("dead target %s outside %s", tg.Addr, tt.dead)
					}
					continue
				}
				for _, lp := range tt.live {
					if lp.Contains(tg.Addr) {
						per[lp.String()]++
					}
				}
				for _, s := range w.inPrefix {
					if !p(s).Contains(tg.Addr) {
						t.Errorf("target %s outside %s", tg.Addr, s)
					}
				}
				if tg.Band != bandOf(tg.Addr) {
					t.Errorf("target %s band %d, expected %d", tg.Addr, tg.Band, bandOf(tg.Addr))
				}
			}
			if dead != w.dead {
				t.Errorf("%d dead, expected %d", dead, w.dead)
			}
			for k, v := range w.perPfx {
				if per[k] != v {
					t.Errorf("%d targets from %s, expected %d", per[k], k, v)
				}
			}
			check := func(name, want string, i int) {
				if want != "" && got[i].Addr.String() != want {
					t.Errorf("%s target %s, expected %s", name, got[i].Addr, want)
				}
			}
			if w.n > 0 {
				check("first", w.first, 0)
				check("last", w.last, w.n-1)
			}
			if w.n > 1 {
				check("second", w.second, 1)
			}
		})
	}
}

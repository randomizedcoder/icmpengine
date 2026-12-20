package main

import (
	"errors"
	"net/netip"
	"testing"
)

func TestNthAddr(t *testing.T) {
	tests := []struct {
		description string
		prefix      string
		n           uint32
		expected    string
		expectedErr error
	}{
		{description: "positive: first address of the IPv4 range", prefix: "10.20.0.0/16", n: 0, expected: "10.20.0.0"},
		{description: "positive: carry into the third octet", prefix: "10.20.0.0/16", n: 256, expected: "10.20.1.0"},
		{description: "positive: IPv6", prefix: "fd20:20::/64", n: 65535, expected: "fd20:20::ffff"},
		{description: "positive: IPv6 carry past 16 bits", prefix: "fd20:20::/64", n: 65536, expected: "fd20:20::1:0"},
		{description: "positive: prefix given with host bits set", prefix: "10.20.3.4/16", n: 1, expected: "10.20.0.1"},
		{description: "boundary: last address of the /16", prefix: "10.20.0.0/16", n: 65535, expected: "10.20.255.255"},
		{description: "boundary: single address prefix", prefix: "10.20.0.7/32", n: 0, expected: "10.20.0.7"},
		{description: "negative: one past the /16", prefix: "10.20.0.0/16", n: 65536, expectedErr: ErrRangeTooSmall},
		{description: "negative: second address of a /32", prefix: "10.20.0.7/32", n: 1, expectedErr: ErrRangeTooSmall},
		{description: "corner: largest index in a /0", prefix: "0.0.0.0/0", n: 1<<32 - 1, expected: "255.255.255.255"},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			got, err := nthAddr(netip.MustParsePrefix(tt.prefix), tt.n)
			if !errors.Is(err, tt.expectedErr) {
				t.Fatalf("error = %v, expected %v", err, tt.expectedErr)
			}
			if err == nil && got.String() != tt.expected {
				t.Errorf("got %s, expected %s", got, tt.expected)
			}
		})
	}
}

func TestBuildTargets(t *testing.T) {
	live, dead := netip.MustParsePrefix("10.20.0.0/16"), netip.MustParsePrefix("10.21.0.0/16")
	type expected struct {
		n, dead     int
		first, last string
		err         bool
	}
	tests := []struct {
		description string
		n, deadPct  int
		expected    expected
	}{
		{description: "positive: all live", n: 1000, deadPct: 0, expected: expected{n: 1000, first: "10.20.0.0", last: "10.20.3.231"}},
		{description: "positive: 10 % dead", n: 1000, deadPct: 10, expected: expected{n: 1000, dead: 100, first: "10.20.0.0", last: "10.21.0.99"}},
		{description: "positive: half dead", n: 1000, deadPct: 50, expected: expected{n: 1000, dead: 500, first: "10.20.0.0", last: "10.21.1.243"}},
		{description: "positive: all dead", n: 10, deadPct: 100, expected: expected{n: 10, dead: 10, first: "10.21.0.0", last: "10.21.0.9"}},
		{description: "boundary: no targets", n: 0, deadPct: 0, expected: expected{}},
		{description: "boundary: the whole /16", n: 65536, deadPct: 0, expected: expected{n: 65536, first: "10.20.0.0", last: "10.20.255.255"}},
		{description: "negative: more live targets than the /16 holds", n: 65537, deadPct: 0, expected: expected{err: true}},
		{description: "negative: negative count", n: -1, deadPct: 0, expected: expected{err: true}},
		{description: "negative: dead share above 100", n: 10, deadPct: 101, expected: expected{err: true}},
		{description: "negative: dead share below 0", n: 10, deadPct: -1, expected: expected{err: true}},
		{description: "corner: share that does not divide evenly rounds down", n: 7, deadPct: 33, expected: expected{n: 7, dead: 2, first: "10.20.0.0", last: "10.21.0.1"}},
		{description: "corner: more than the /16 fits when half are dead", n: 100000, deadPct: 50, expected: expected{n: 100000, dead: 50000, first: "10.20.0.0", last: "10.21.195.79"}},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			got, err := buildTargets(live, dead, tt.n, tt.deadPct)
			if (err != nil) != tt.expected.err {
				t.Fatalf("error = %v, expected error %t", err, tt.expected.err)
			}
			if err != nil {
				return
			}
			nDead := 0
			seen := map[string]bool{}
			for _, g := range got {
				if g.Dead {
					nDead++
				}
				if seen[g.Addr] {
					t.Fatalf("address %s appears twice", g.Addr)
				}
				seen[g.Addr] = true
			}
			if len(got) != tt.expected.n || nDead != tt.expected.dead {
				t.Fatalf("got %d targets, %d dead; expected %d, %d", len(got), nDead, tt.expected.n, tt.expected.dead)
			}
			if len(got) > 0 && (got[0].Addr != tt.expected.first || got[len(got)-1].Addr != tt.expected.last) {
				t.Errorf("first, last = %s, %s; expected %s, %s", got[0].Addr, got[len(got)-1].Addr, tt.expected.first, tt.expected.last)
			}
		})
	}
}

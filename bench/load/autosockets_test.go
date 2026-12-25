//go:build !oldengine && !nosockets && !noautosockets

package main

import (
	"context"
	"slices"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/randomizedcoder/icmpengine"
)

// TestSocketOptions checks -sockets and -auto-sockets together.
func TestSocketOptions(t *testing.T) {
	n := func(n int) *int { return &n }
	tests := []struct {
		description string
		sockets     int
		given       bool
		auto        *int
		expected    int // sockets at first; 0 for an error
	}{
		{"positive: -auto-sockets 4 is adaptive: starts with 1", 1, false, n(4), 1},
		{"positive: -sockets 4", 4, true, nil, 4},
		{"negative: -auto-sockets 0", 1, false, n(0), 0},
		{"negative: both, also when they agree", 1, true, n(1), 0},
		{"boundary: neither", 1, false, nil, 1},
		{"boundary: -auto-sockets 65", 1, false, n(65), 0},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			got := 0
			opts, err := socketOptions(tc.sockets, tc.given, tc.auto)
			if err == nil {
				var e *icmpengine.Engine
				if e, err = icmpengine.New(opts...); err == nil {
					got = e.Sockets()
				}
			}
			if got != tc.expected {
				t.Errorf("%d sockets (%v), want %d", got, err, tc.expected)
			}
		})
	}
}

type socketScript struct{ n atomic.Int64 }

func (s *socketScript) Sockets() int { return int(s.n.Load()) }

// TestWatchSockets follows a scripted number of sockets: 10 s of warm-up and 60 s
// of measured time, in synctest's time.
func TestWatchSockets(t *testing.T) {
	type change struct {
		at time.Duration // from the start
		n  int
	}
	const s = time.Second
	tests := []struct {
		description string
		changes     []change
		expected    SocketUse
	}{
		{"positive: grows and shrinks", []change{{30 * s, 2}, {31 * s, 4}, {50 * s, 2}, {60 * s, 1}}, SocketUse{Min: 1, Max: 4, End: 1, Changes: []SocketChange{{20, 2}, {21, 4}, {40, 2}, {50, 1}}}},
		{"negative: never changes", nil, SocketUse{Min: 1, Max: 1, End: 1}},
		{"boundary: a change in the warm-up is not in the minimum", []change{{5 * s, 2}}, SocketUse{Min: 2, Max: 2, End: 2, Changes: []SocketChange{{-5, 2}}}},
		{"boundary: a change after the measured time", []change{{71 * s, 2}}, SocketUse{Min: 1, Max: 1, End: 1}},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var p socketScript
				p.n.Store(1)
				for _, c := range tc.changes {
					time.AfterFunc(c.at, func() { p.n.Store(int64(c.n)) })
				}
				warm := time.Now().Add(10 * s)
				got := watchSockets(context.Background(), &p, warm, warm.Add(60*s))
				near := func(a, b SocketChange) bool { return a.N == b.N && a.T >= b.T && a.T <= b.T+0.1 }
				if got.Min != tc.expected.Min || got.Max != tc.expected.Max || got.End != tc.expected.End ||
					!slices.EqualFunc(got.Changes, tc.expected.Changes, near) {
					t.Errorf("%+v, want %+v", *got, tc.expected)
				}
			})
		})
	}
	if u := watchSockets(context.Background(), plainPinger{}, time.Now(), time.Now()); u != nil {
		t.Errorf("an engine that does not tell: %+v, want nil", u)
	}
}

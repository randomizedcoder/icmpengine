package icmpengine

import (
	"context"
	"errors"
	"flag"
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var (
	scaleCycles = flag.Int("scale-cycles", 0, "TestScaleCycles: how many bursts; 0 skips it")
	scaleOn     = flag.Duration("scale-on", 15*time.Second, "TestScaleCycles: how long a burst lasts")
	scaleOff    = flag.Duration("scale-off", 25*time.Second, "TestScaleCycles: how long the light load after it lasts")
)

// TestScaleCycles has a real engine adapt its sockets to bursts of real packets to
// 127.0.0.0/8, by itself. It takes as long as asked for, and an idle machine:
//
//	go test -run TestScaleCycles -scale-cycles=1 .
func TestScaleCycles(t *testing.T) {
	if *scaleCycles <= 0 {
		t.Skip("give -scale-cycles")
	}
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(max(4, runtime.GOMAXPROCS(0))))
	const closedEarly = -1
	tests := []struct {
		description string
		targets     int  // pinged in a burst, each as fast as it answers
		close       bool // in the first burst
		expected    int  // sockets at least in each burst; 1: never more
	}{
		{"positive: 64 targets in the bursts, 1 between them", 64, false, 2},
		{"negative: 1 target all the time", 0, false, 1},
		{"corner: Close in a burst", 64, true, closedEarly},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			before := runtime.NumGoroutine()
			e, _ := startSockets(t, netip.MustParseAddr("127.0.0.1"), WithAutoSockets(4))
			defer func() { _ = e.Close() }()
			var failures, sent atomic.Int64
			ping := func(addr netip.Addr, interval time.Duration, until time.Time) {
				for time.Now().Before(until) {
					r, err := e.Ping(context.Background(), addr, 100, interval)
					if err != nil {
						if !tc.close || !errors.Is(err, context.Canceled) && !errors.Is(err, ErrNotStarted) {
							t.Errorf("Ping: %v", err)
						}
						return
					}
					failures.Add(int64(r.Failures))
					sent.Add(int64(r.Successes + r.Failures))
				}
			}
			cycles := *scaleCycles
			if tc.close {
				cycles = 1
			}
			start := time.Now()
			end := start.Add(time.Duration(cycles) * (*scaleOn + *scaleOff))
			var wg sync.WaitGroup
			wg.Go(func() { ping(netip.MustParseAddr("127.0.0.1"), 10*time.Millisecond, end) })
			targets := loopbackTargets(tc.targets, 0, 0)
			for i := range cycles {
				on := start.Add(time.Duration(i) * (*scaleOn + *scaleOff))
				time.Sleep(time.Until(on))
				if n := e.Sockets(); n != 1 {
					t.Errorf("cycle %d: %d sockets before the burst, want 1", i, n)
				}
				for _, target := range targets {
					wg.Go(func() { ping(target.Addr, 0, on.Add(*scaleOn)) })
				}
				if tc.close {
					time.Sleep(*scaleOn / 2)
					if err := e.Close(); err != nil {
						t.Errorf("Close: %v", err)
					}
					break
				}
				n := 0
				for time.Until(on.Add(*scaleOn)) > 0 {
					n = max(n, e.Sockets())
					time.Sleep(10 * time.Millisecond)
				}
				t.Logf("cycle %d: up to %d sockets, %d packets so far, %d lost", i, n, sent.Load(), failures.Load())
				if n < tc.expected || tc.expected == 1 && n > 1 {
					t.Errorf("cycle %d: up to %d sockets, want %d", i, n, tc.expected)
				}
			}
			wg.Wait()
			if tc.close {
				for deadline := time.Now().Add(5 * time.Second); runtime.NumGoroutine() > before; time.Sleep(time.Millisecond) {
					if time.Now().After(deadline) {
						t.Fatalf("%d goroutines, %d before", runtime.NumGoroutine(), before)
					}
				}
				return
			}
			if n := e.Sockets(); n != 1 {
				t.Errorf("%d sockets at the end, want 1", n)
			}
			if failures.Load() != 0 {
				t.Errorf("%d of %d packets lost", failures.Load(), sent.Load())
			}
		})
	}
}

package icmpengine

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"
)

// quietEngine starts a fake-success engine whose requests are never answered,
// except those reply says to answer after a simulated RTT.
func quietEngine(t *testing.T, reply func(addr netip.Addr, i int) (time.Duration, bool), opts ...Option) *Engine {
	t.Helper()
	e, err := New(append([]Option{WithFakeSuccess(true)}, opts...)...)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if reply == nil {
		reply = func(netip.Addr, int) (time.Duration, bool) { return 0, false }
	}
	e.responder = reply
	if err := e.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	return e
}

// TestExpirerWake checks that every Ping ends at its own timeout, whatever the
// expirer was sleeping for when it started. The clock is synctest's, so the
// times are exact.
func TestExpirerWake(t *testing.T) {
	const answered = -1 // in after: the Ping succeeds instead of timing out
	type ping struct {
		timeout time.Duration
		reply   time.Duration // simulated RTT; 0 for no answer
	}
	repeat := func(p ping, n int) []ping {
		ps := make([]ping, n)
		for i := range ps {
			ps[i] = p
		}
		return ps
	}
	tests := []struct {
		description string
		pings       []ping // started in this order, each once the engine is idle
		together    bool   // start all but the first without waiting in between
		expected    []time.Duration
	}{
		{
			description: "positive: a 10 ms Ping starts behind a 10 s one",
			pings:       []ping{{timeout: 10 * time.Second}, {timeout: 10 * time.Millisecond}},
			expected:    []time.Duration{10 * time.Second, 10 * time.Millisecond},
		},
		{
			description: "positive: 5 s, 1 s and 10 ms, started in that order",
			pings:       []ping{{timeout: 5 * time.Second}, {timeout: time.Second}, {timeout: 10 * time.Millisecond}},
			expected:    []time.Duration{5 * time.Second, time.Second, 10 * time.Millisecond},
		},
		{
			description: "negative: a 10 s Ping starts behind a 10 ms one",
			pings:       []ping{{timeout: 10 * time.Millisecond}, {timeout: 10 * time.Second}},
			expected:    []time.Duration{10 * time.Millisecond, 10 * time.Second},
		},
		{
			description: "negative: the soonest is answered while the expirer sleeps",
			pings:       []ping{{timeout: 2 * time.Second}, {timeout: time.Second, reply: 10 * time.Millisecond}},
			expected:    []time.Duration{2 * time.Second, answered},
		},
		{
			description: "boundary: the same expiry as the one slept for",
			pings:       []ping{{timeout: time.Second}, {timeout: time.Second}},
			expected:    []time.Duration{time.Second, time.Second},
		},
		{
			description: "boundary: 1 ns sooner than the one slept for",
			pings:       []ping{{timeout: time.Second}, {timeout: time.Second - 1}},
			expected:    []time.Duration{time.Second, time.Second - 1},
		},
		{
			description: "corner: 100 sooner Pings before the expirer runs again",
			pings:       append([]ping{{timeout: 10 * time.Second}}, repeat(ping{timeout: 10 * time.Millisecond}, 100)...),
			together:    true,
			expected: append([]time.Duration{10 * time.Second}, func() []time.Duration {
				ds := make([]time.Duration, 100)
				for i := range ds {
					ds[i] = 10 * time.Millisecond
				}
				return ds
			}()...),
		},
	}
	for _, tc := range tests {
		for _, shards := range []int{1, 4} {
			t.Run(fmt.Sprintf("%s, %d shards", tc.description, shards), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					addr := func(i int) netip.Addr { return netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)}) }
					replies := make(map[netip.Addr]time.Duration)
					for i, p := range tc.pings {
						replies[addr(i)] = p.reply
					}
					e := quietEngine(t, func(a netip.Addr, _ int) (time.Duration, bool) { return replies[a], replies[a] > 0 }, WithSockets(shards))
					defer e.Close()

					results := make([]Result, len(tc.pings))
					errs := make([]error, len(tc.pings))
					for i, p := range tc.pings {
						go func() {
							results[i], errs[i] = e.Ping(context.Background(), addr(i), 1, 0, PingTimeout(p.timeout))
						}()
						if i == 0 || !tc.together {
							synctest.Wait()
						}
					}
					time.Sleep(time.Minute)
					synctest.Wait()

					for i, want := range tc.expected {
						r := results[i]
						if errs[i] != nil {
							t.Errorf("ping %d: %v", i, errs[i])
						}
						if want == answered {
							if r.Successes != 1 || r.Failures != 0 {
								t.Errorf("ping %d: %d successes, %d failures, want 1, 0", i, r.Successes, r.Failures)
							}
							continue
						}
						if r.Failures != 1 || r.Duration != want {
							t.Errorf("ping %d: %d failures after %s, want 1 after %s", i, r.Failures, r.Duration, want)
						}
					}
				})
			})
		}
	}
}

// TestExpirerWakeSignal checks which pushes signal the expirer. The expirer is
// marked as running but is not, so that the signals stay where they can be
// counted; none of the pushes may block.
func TestExpirerWakeSignal(t *testing.T) {
	const slept = time.Minute // what the expirer sleeps for, from the start
	tests := []struct {
		description string
		timeouts    []time.Duration
		expected    int // signals left for the expirer
	}{
		{"positive: a sooner expiry", []time.Duration{time.Second}, 1},
		{"negative: a later expiry", []time.Duration{time.Hour}, 0},
		{"negative: no push at all", nil, 0},
		{"boundary: the same expiry", []time.Duration{slept}, 0},
		{"boundary: 1 ns sooner", []time.Duration{slept - 1}, 1},
		{"boundary: 1 ns later", []time.Duration{slept + 1}, 0},
		{"corner: three sooner ones leave one signal", []time.Duration{3 * time.Second, 2 * time.Second, time.Second}, 1},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				e := sendEngine(t, WithFakeSuccess(true))
				e.shards[0].expirerRun, e.shards[0].sleepUntil = true, time.Now().Add(slept)
				for i, d := range tc.timeouts {
					ps := pingSend{addr: netip.AddrFrom4([4]byte{10, 0, 0, byte(i)}), shard: e.shards[0], proto: proto4, timeout: d, pending: make([]pending, 1)}
					if st, _, err := e.sendPacket(&ps, 0, true); st != sendOK || err != nil {
						t.Fatalf("sendPacket = %v, %v", st, err)
					}
				}
				if got := len(e.shards[0].wake); got != tc.expected {
					t.Errorf("%d signals, want %d", got, tc.expected)
				}
			})
		})
	}
}

// TestExpirerWakeClose is the corner of the table above that ends in Close: a
// wake-up is pending while the engine shuts down. synctest reports a goroutine
// left behind.
func TestExpirerWakeClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := quietEngine(t, nil)
		start := time.Now()
		errs := make(chan error, 2)
		ping := func(last byte, d time.Duration) {
			_, err := e.Ping(context.Background(), netip.AddrFrom4([4]byte{10, 0, 0, last}), 1, 0, PingTimeout(d))
			errs <- err
		}
		go ping(1, time.Hour)
		synctest.Wait()
		e.shards[0].mu.Lock()
		e.shards[0].wake <- struct{}{}
		e.shards[0].mu.Unlock()
		go ping(2, time.Minute)
		if err := e.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
		if d := time.Since(start); d != 0 {
			t.Errorf("Close took %s, want 0", d)
		}
		for range 2 {
			if err := <-errs; !errors.Is(err, context.Canceled) && !errors.Is(err, ErrNotStarted) {
				t.Errorf("Ping = %v, want the engine closed", err)
			}
		}
	})
}

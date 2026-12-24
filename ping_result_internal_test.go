package icmpengine

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"testing"
	"testing/synctest"
	"time"
)

// TestPingResultChannel checks what a Ping makes of its results and of a
// cancellation, which arrive on one channel. The clock is synctest's: packets
// go out 1 s apart and time out after 500 ms, and synctest fails a row that
// leaves a goroutine behind.
func TestPingResultChannel(t *testing.T) {
	const (
		ms      = time.Millisecond
		noReply = -1
	)
	var (
		addr    = netip.MustParseAddr("192.0.2.1")
		errGone = errors.New("the caller has gone")
	)
	// answer resolves the outstanding packet, as a receiver does.
	answer := func(e *Engine) {
		e.shards[0].mu.Lock()
		p, ok := e.shards[0].queue.peek()
		if ok {
			e.shards[0].queue.removeEntry(p)
		}
		e.shards[0].mu.Unlock()
		if ok {
			p.sink.results <- pingResult{Pkt: p.pkt, RTT: 100 * ms, HopLimit: -1}
		}
	}
	type result struct {
		rtts     []time.Duration
		failures int
		err      error // nil, errGone, or context.Canceled for a closed engine
		took     time.Duration
		sent     int
	}
	tests := []struct {
		description string
		count       int
		replies     []time.Duration // RTT of each packet, or noReply
		at          time.Duration   // when act runs
		act         func(e *Engine, cancel context.CancelCauseFunc)
		before      bool // cancel before the call
		expected    result
	}{
		{
			description: "positive: 3 packets, all answered",
			count:       3, replies: []time.Duration{10 * ms, 20 * ms, 30 * ms},
			expected: result{rtts: []time.Duration{10 * ms, 20 * ms, 30 * ms}, took: 2030 * ms, sent: 3},
		},
		{
			description: "positive: success, timeout, success",
			count:       3, replies: []time.Duration{10 * ms, noReply, 30 * ms},
			expected: result{rtts: []time.Duration{10 * ms, 30 * ms}, failures: 1, took: 2030 * ms, sent: 3},
		},
		{
			description: "negative: the caller cancels while waiting for packet 2 of 3",
			count:       3, replies: []time.Duration{10 * ms, noReply, 30 * ms},
			at: 1100 * ms, act: func(_ *Engine, cancel context.CancelCauseFunc) { cancel(errGone) },
			expected: result{rtts: []time.Duration{10 * ms}, err: errGone, took: 1100 * ms, sent: 2},
		},
		{
			description: "negative: the caller cancels between packets 1 and 2",
			count:       3, replies: []time.Duration{10 * ms, 20 * ms, 30 * ms},
			at: 600 * ms, act: func(_ *Engine, cancel context.CancelCauseFunc) { cancel(errGone) },
			expected: result{rtts: []time.Duration{10 * ms}, err: errGone, took: 600 * ms, sent: 1},
		},
		{
			description: "negative: the engine closes while waiting",
			count:       3, replies: []time.Duration{10 * ms, noReply, 30 * ms},
			at: 1100 * ms, act: func(e *Engine, _ context.CancelCauseFunc) { _ = e.Close() },
			expected: result{rtts: []time.Duration{10 * ms}, err: context.Canceled, took: 1100 * ms, sent: 2},
		},
		{
			description: "negative: the engine closes between packets 1 and 2",
			count:       3, replies: []time.Duration{10 * ms, 20 * ms, 30 * ms},
			at: 600 * ms, act: func(e *Engine, _ context.CancelCauseFunc) { _ = e.Close() },
			expected: result{rtts: []time.Duration{10 * ms}, err: context.Canceled, took: 600 * ms, sent: 1},
		},
		{
			description: "boundary: count 0",
			expected:    result{},
		},
		{
			description: "boundary: count 1, canceled before the call",
			count:       1, replies: []time.Duration{10 * ms}, before: true,
			expected: result{err: errGone},
		},
		{
			description: "corner: a result and then the cancellation are both queued",
			count:       3, replies: []time.Duration{noReply, 10 * ms, 10 * ms},
			at: 100 * ms, act: func(e *Engine, cancel context.CancelCauseFunc) { answer(e); cancel(errGone) },
			expected: result{rtts: []time.Duration{100 * ms}, err: errGone, took: 100 * ms, sent: 1},
		},
		{
			description: "corner: canceled when every packet has already resolved",
			count:       1, replies: []time.Duration{noReply},
			at: 100 * ms, act: func(e *Engine, cancel context.CancelCauseFunc) { answer(e); cancel(errGone) },
			expected: result{rtts: []time.Duration{100 * ms}, took: 100 * ms, sent: 1},
		},
		{
			description: "corner: the engine closes and the caller cancels at once",
			count:       2, replies: []time.Duration{noReply, noReply},
			at: 100 * ms, act: func(e *Engine, cancel context.CancelCauseFunc) { e.cancel(); cancel(errGone) },
			expected: result{err: context.Canceled, took: 100 * ms, sent: 1},
		},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				sent := 0
				e := quietEngine(t, func(_ netip.Addr, i int) (time.Duration, bool) {
					sent++
					return tc.replies[i], tc.replies[i] != noReply
				}, WithTimeout(500*ms))
				defer func() { _ = e.Close() }()
				ctx, cancel := context.WithCancelCause(context.Background())
				defer cancel(nil)
				if tc.before {
					cancel(errGone)
				}
				if tc.act != nil {
					time.AfterFunc(tc.at, func() { tc.act(e, cancel) })
				}

				start := time.Now()
				r, err := e.Ping(ctx, addr, tc.count, time.Second)
				took := time.Since(start)

				ex := tc.expected
				if !slices.Equal(r.RTTs, ex.rtts) || r.Successes != len(ex.rtts) || r.Failures != ex.failures {
					t.Errorf("RTTs %v, %d successes, %d failures; want %v, %d failures", r.RTTs, r.Successes, r.Failures, ex.rtts, ex.failures)
				}
				if (err == nil) != (ex.err == nil) || !errors.Is(err, ex.err) {
					t.Errorf("err = %v, want %v", err, ex.err)
				}
				if took != ex.took {
					t.Errorf("took %v, want %v", took, ex.took)
				}
				if sent != ex.sent {
					t.Errorf("sent %d packets, want %d", sent, ex.sent)
				}
				synctest.Wait()
				e.shards[0].mu.Lock()
				defer e.shards[0].mu.Unlock()
				if n := e.shards[0].queue.len(); n != 0 || len(e.shards[0].active) != 0 {
					t.Errorf("%d entries and %d addresses left", n, len(e.shards[0].active))
				}
			})
		})
	}
}

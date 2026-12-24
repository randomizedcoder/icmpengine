package icmpengine

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
)

// readResult is one scripted outcome of fakeSocket.ReadFrom.
type readResult struct {
	data     []byte
	hopLimit int
	kernel   time.Time
	peer     net.Addr
	err      error
}

// fakeSocket is a socketReader fed from a channel. With nothing queued it
// blocks until the read deadline and returns a timeout, like a real socket.
// errq holds error-queue entries returned by readErrQueue.
type fakeSocket struct {
	ch       chan readResult
	errq     chan icmpErrorEvent
	deadline time.Time
}

func (f *fakeSocket) readErrQueue() ([]icmpErrorEvent, error) {
	var evs []icmpErrorEvent
	for {
		select {
		case ev := <-f.errq:
			evs = append(evs, ev)
		default:
			return evs, nil
		}
	}
}

func (f *fakeSocket) SetReadDeadline(t time.Time) error { f.deadline = t; return nil }

func (f *fakeSocket) readMsg(b []byte) (int, rxMeta, net.Addr, error) {
	timer := time.NewTimer(time.Until(f.deadline))
	defer timer.Stop()
	select {
	case r := <-f.ch:
		return copy(b, r.data), rxMeta{hopLimit: r.hopLimit, kernel: r.kernel}, r.peer, r.err
	case <-timer.C:
		return 0, rxMeta{hopLimit: -1}, nil, os.ErrDeadlineExceeded
	}
}

// countingHandler counts log records whose message matches msg.
type countingHandler struct {
	msg string
	n   *atomic.Int64
}

func (h countingHandler) Enabled(context.Context, slog.Level) bool { return true }
func (h countingHandler) Handle(_ context.Context, r slog.Record) error {
	if r.Message == h.msg {
		h.n.Add(1)
	}
	return nil
}
func (h countingHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h countingHandler) WithGroup(string) slog.Handler      { return h }

// TestReceiverReadErrors drives the receiver loop with scripted socket reads
// and checks that only a closed socket is fatal.
func TestReceiverReadErrors(t *testing.T) {
	target := netip.MustParseAddr("192.0.2.1")
	peer := &net.UDPAddr{IP: net.IP(target.AsSlice())}
	reply := func(seq sequence) readResult { return readResult{data: echoReply(seq, 8), peer: peer} }
	errs := func(err error, n int) []readResult {
		out := make([]readResult, n)
		for i := range out {
			out[i] = readResult{err: err}
		}
		return out
	}

	type want struct {
		successes  int           // Ping B successes (when pingB)
		icmpErrs   int           // Ping B len(ICMPErrors) (when pingB)
		alive      bool          // engine context still live afterwards
		errIs      error         // errors.Is target for Engine.Err(); nil = Err() nil
		maxLogs    int64         // upper bound on "read error" log lines (0 = unchecked)
		minElapsed time.Duration // lower bound on fake time to drain the script
	}
	tests := []struct {
		description string
		pingB       bool // run a count-1 Ping that only an injected reply can satisfy
		cancelFirst bool // shut the engine down before the script runs
		idle        time.Duration
		script      func(bSeq sequence) []readResult
		errq        func(bSeq sequence) []icmpErrorEvent // queued before the script
		expected    want
	}{
		{
			description: "positive: idle timeouts keep the receiver looping",
			idle:        5 * time.Second,
			script:      func(sequence) []readResult { return nil },
			expected:    want{alive: true},
		},
		{
			description: "positive: ECONNREFUSED is survivable and the next reply is delivered (reported bug)",
			pingB:       true,
			script: func(b sequence) []readResult {
				return append(errs(syscall.ECONNREFUSED, 1), reply(b))
			},
			expected: want{successes: 1, alive: true},
		},
		{
			description: "positive: EHOSTUNREACH is survivable",
			pingB:       true,
			script:      func(b sequence) []readResult { return append(errs(syscall.EHOSTUNREACH, 1), reply(b)) },
			expected:    want{successes: 1, alive: true},
		},
		{
			description: "positive: ENETUNREACH is survivable",
			pingB:       true,
			script:      func(b sequence) []readResult { return append(errs(syscall.ENETUNREACH, 1), reply(b)) },
			expected:    want{successes: 1, alive: true},
		},
		{
			description: "positive: EMSGSIZE is survivable",
			pingB:       true,
			script:      func(b sequence) []readResult { return append(errs(syscall.EMSGSIZE, 1), reply(b)) },
			expected:    want{successes: 1, alive: true},
		},
		{
			description: "positive: ENOBUFS is survivable",
			pingB:       true,
			script:      func(b sequence) []readResult { return append(errs(syscall.ENOBUFS, 1), reply(b)) },
			expected:    want{successes: 1, alive: true},
		},
		{
			description: "positive: a read error caused by a queued ICMP error resolves the ping",
			pingB:       true,
			errq: func(b sequence) []icmpErrorEvent {
				return []icmpErrorEvent{{dst: target, seq: b, hasSeq: true, err: ICMPError{Kind: Unreachable, Errno: syscall.EHOSTUNREACH}}}
			},
			script:   func(sequence) []readResult { return errs(syscall.EHOSTUNREACH, 1) },
			expected: want{icmpErrs: 1, alive: true},
		},
		{
			description: "negative: socket closed while the engine is live is fatal",
			script:      func(sequence) []readResult { return errs(net.ErrClosed, 1) },
			expected:    want{alive: false, errIs: net.ErrClosed},
		},
		{
			description: "boundary: socket closed after engine shutdown exits cleanly",
			cancelFirst: true,
			script:      func(sequence) []readResult { return errs(net.ErrClosed, 1) },
			expected:    want{alive: false},
		},
		{
			description: "corner: error storm backs off and rate-limits logging",
			script:      func(sequence) []readResult { return errs(syscall.ECONNREFUSED, 10000) },
			expected:    want{alive: true, maxLogs: 11, minElapsed: time.Hour},
		},
		{
			description: "corner: zero-byte read with nil error is ignored",
			script:      func(sequence) []readResult { return []readResult{{data: []byte{}, peer: peer}} },
			expected:    want{alive: true},
		},
	}

	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var logs atomic.Int64
				e, err := New(
					WithFakeSuccess(true),
					WithTimeout(time.Second),
					WithReadDeadline(time.Second),
					WithLogger(slog.New(countingHandler{msg: "receiver read error, continuing", n: &logs})),
				)
				if err != nil {
					t.Fatalf("New: %v", err)
				}
				e.responder = func(netip.Addr, int) (time.Duration, bool) { return 0, false }
				ctx := context.Background()
				if err := e.Start(ctx); err != nil {
					t.Fatalf("Start: %v", err)
				}
				defer func() { _ = e.Close() }()

				fs := &fakeSocket{ch: make(chan readResult, 10001), errq: make(chan icmpErrorEvent, 16)}
				e.receiversWG.Add(1)
				go e.receiver(proto4, 0, fs)

				bSeq := sequence(e.seqNext.Load())
				done := make(chan Result, 1)
				if tc.pingB {
					go func() {
						r, _ := e.Ping(ctx, target, 1, 0, PayloadSize(0))
						done <- r
					}()
					synctest.Wait()
				}
				if tc.cancelFirst {
					e.cancel()
				}

				start := time.Now()
				if tc.errq != nil {
					for _, ev := range tc.errq(bSeq) {
						fs.errq <- ev
					}
				}
				for _, r := range tc.script(bSeq) {
					fs.ch <- r
				}
				// A receiver that exited (shutdown) never drains the queue.
				for len(fs.ch) > 0 && e.ctx.Err() == nil {
					time.Sleep(10 * time.Millisecond)
				}
				if tc.idle > 0 {
					time.Sleep(tc.idle)
				}
				synctest.Wait()
				elapsed := time.Since(start)

				ex := tc.expected
				if tc.pingB {
					r := <-done
					if r.Successes != ex.successes || len(r.ICMPErrors) != ex.icmpErrs {
						t.Errorf("Ping B successes/icmpErrs = %d/%d, want %d/%d", r.Successes, len(r.ICMPErrors), ex.successes, ex.icmpErrs)
					}
				}
				if alive := e.ctx.Err() == nil; alive != ex.alive {
					t.Errorf("engine alive = %v, want %v", alive, ex.alive)
				}
				if ex.errIs == nil && e.Err() != nil {
					t.Errorf("Err() = %v, want nil", e.Err())
				}
				if ex.errIs != nil && !errors.Is(e.Err(), ex.errIs) {
					t.Errorf("Err() = %v, want %v", e.Err(), ex.errIs)
				}
				if ex.maxLogs > 0 && logs.Load() > ex.maxLogs {
					t.Errorf("read-error log lines = %d, want <= %d", logs.Load(), ex.maxLogs)
				}
				if elapsed < ex.minElapsed {
					t.Errorf("drained in %s of fake time, want >= %s (busy-spin?)", elapsed, ex.minElapsed)
				}
			})
		})
	}
}

// TestReadErrBackoff covers the transient read-error backoff schedule.
func TestReadErrBackoff(t *testing.T) {
	tests := []struct {
		description string
		n           int
		maxDelay    time.Duration
		expected    time.Duration
	}{
		{"positive: first error waits the minimum", 1, time.Second, time.Millisecond},
		{"positive: doubles per consecutive error", 4, time.Second, 8 * time.Millisecond},
		{"boundary: capped at the read deadline", 11, time.Second, time.Second},
		{"boundary: exactly at the cap", 11, 1024 * time.Millisecond, 1024 * time.Millisecond},
		{"negative: n=0 treated as the first error", 0, time.Second, time.Millisecond},
		{"corner: huge n does not overflow the shift", 1 << 30, time.Hour, time.Millisecond << 20},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			if got := readErrBackoff(tc.n, tc.maxDelay); got != tc.expected {
				t.Errorf("readErrBackoff(%d, %s) = %s, want %s", tc.n, tc.maxDelay, got, tc.expected)
			}
		})
	}
}

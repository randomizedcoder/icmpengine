package icmpengine

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/net/icmp"
)

// TestSendErrors injects write failures and checks which ones fail only the
// packet (Ping continues) and which abort the Ping.
func TestSendErrors(t *testing.T) {
	target := netip.MustParseAddr("192.0.2.1")
	const timeout = time.Second

	type want struct {
		errIs    error // errors.Is target for Ping's error; nil = no error
		anyErr   bool  // Ping must return some error (non-errno cases)
		failures int
		maxWait  time.Duration // upper bound on fake time Ping took
		minWait  time.Duration
		writes   int // total writePacket calls; 0 = unchecked
	}
	tests := []struct {
		description string
		count       int
		writeErr    error
		staleWrites int // writeErr only on the first staleWrites calls (0 = every call)
		expected    want
	}{
		{
			description: "positive: successful send waits for its timeout",
			count:       1,
			expected:    want{failures: 1, minWait: timeout, maxWait: timeout},
		},
		{
			description: "positive: EMSGSIZE fails the packet without waiting",
			count:       1,
			writeErr:    syscall.EMSGSIZE,
			expected:    want{failures: 1},
		},
		{
			description: "positive: EHOSTUNREACH fails the packet",
			count:       1,
			writeErr:    syscall.EHOSTUNREACH,
			expected:    want{failures: 1},
		},
		{
			description: "positive: ENETUNREACH fails the packet",
			count:       1,
			writeErr:    syscall.ENETUNREACH,
			expected:    want{failures: 1},
		},
		{
			description: "positive: ENOBUFS fails the packet",
			count:       1,
			writeErr:    syscall.ENOBUFS,
			expected:    want{failures: 1},
		},
		{
			description: "negative: unexpected errno aborts the Ping",
			count:       3,
			writeErr:    syscall.EBADF,
			expected:    want{errIs: syscall.EBADF},
		},
		{
			description: "negative: non-errno write error (short write) aborts the Ping",
			count:       1,
			writeErr:    errors.New("icmpengine: short write"),
			expected:    want{anyErr: true},
		},
		{
			description: "corner: a stale ICMP error on one send is retried and the packet goes out",
			count:       1,
			writeErr:    syscall.EHOSTUNREACH,
			staleWrites: 1,
			expected:    want{failures: 1, minWait: timeout, maxWait: timeout, writes: 2},
		},
		{
			description: "boundary: stale errors on exactly staleSendRetries retries, then sent",
			count:       1,
			writeErr:    syscall.ECONNREFUSED,
			staleWrites: staleSendRetries,
			expected:    want{failures: 1, minWait: timeout, maxWait: timeout, writes: staleSendRetries + 1},
		},
		{
			description: "boundary: an error on every attempt (1 + staleSendRetries) fails the packet",
			count:       1,
			writeErr:    syscall.EHOSTUNREACH,
			staleWrites: staleSendRetries + 1,
			expected:    want{failures: 1, writes: staleSendRetries + 1},
		},
		{
			description: "negative: a persistent EMSGSIZE is retried, then fails without waiting",
			count:       1,
			writeErr:    syscall.EMSGSIZE,
			expected:    want{failures: 1, writes: staleSendRetries + 1},
		},
		{
			description: "negative: an unexpected errno is not retried",
			count:       1,
			writeErr:    syscall.EBADF,
			expected:    want{errIs: syscall.EBADF, writes: 1},
		},
		{
			description: "boundary: every packet rejected finishes without timeouts",
			count:       5,
			writeErr:    syscall.EMSGSIZE,
			expected:    want{failures: 5},
		},
		{
			description: "corner: errno wrapped in net.OpError/os.SyscallError is still per-packet",
			count:       2,
			writeErr:    &net.OpError{Op: "write", Err: os.NewSyscallError("sendto", syscall.EMSGSIZE)},
			expected:    want{failures: 2},
		},
	}

	orig := writePacket
	t.Cleanup(func() { writePacket = orig })

	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				writes := 0
				writePacket = func(_ *icmp.PacketConn, wb []byte, _ *net.UDPAddr) error {
					writes++
					if tc.staleWrites > 0 && writes > tc.staleWrites {
						return nil
					}
					return tc.writeErr
				}
				e, err := New(WithTimeout(timeout))
				if err != nil {
					t.Fatalf("New: %v", err)
				}
				// Started on "real" (nil) sockets without opening any: writes
				// go to the injected writePacket.
				e.ctx, e.cancel = context.WithCancel(context.Background())
				e.started.Store(true)
				e.available[proto4] = true
				defer func() { _ = e.Close() }()

				start := time.Now()
				r, perr := e.Ping(context.Background(), target, tc.count, 0)
				took := time.Since(start)

				ex := tc.expected
				switch {
				case ex.errIs != nil:
					if !errors.Is(perr, ex.errIs) {
						t.Errorf("Ping err = %v, want %v", perr, ex.errIs)
					}
				case ex.anyErr:
					if perr == nil {
						t.Error("Ping err = nil, want an error")
					}
				case perr != nil:
					t.Errorf("Ping err = %v, want nil", perr)
				}
				if ex.writes > 0 && writes != ex.writes {
					t.Errorf("writePacket calls = %d, want %d", writes, ex.writes)
				}
				if r.Failures != ex.failures {
					t.Errorf("Failures = %d, want %d", r.Failures, ex.failures)
				}
				if took < ex.minWait || took > ex.maxWait {
					t.Errorf("Ping took %s, want [%s, %s]", took, ex.minWait, ex.maxWait)
				}
				e.shards[0].mu.Lock()
				_, left := e.shards[0].queue.peek()
				e.shards[0].mu.Unlock()
				if left {
					t.Error("pending entry left in the expiry queue")
				}
			})
		})
	}
}

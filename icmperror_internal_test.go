package icmpengine

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
)

// step is one scripted event delivered while a Ping is in flight.
type step struct {
	wait   time.Duration // fake time to let pass first
	seqOff int           // wire seq relative to the Ping's base (negative = earlier Ping)
	reply  bool          // deliver an echo reply (else an ICMP error)
	hop    int           // reply hop limit
	kind   ICMPErrorKind // ICMP error kind (when !reply)
	mtu    int
	noSeq  bool // error without a sequence (local error)
	skip   bool // deliver nothing (let the packet time out)
	// thenErr also delivers an Unreachable for the same sequence afterwards.
	thenErr bool
}

// TestHandleICMPError runs a Ping against a never-responding fake engine and
// injects replies and ICMP errors at chosen moments.
func TestHandleICMPError(t *testing.T) {
	target := netip.MustParseAddr("192.0.2.1")
	router := netip.MustParseAddr("192.0.2.254")
	const timeout = 10 * time.Second

	type want struct {
		successes, failures int
		kinds               []ICMPErrorKind // kinds in Result.ICMPErrors (nil = none)
		seqs                []int           // Seq of each ICMPError
		anyErrs             bool            // don't check ICMPErrors (racy boundary)
		pathMTU             int
		hopLimits           []int
		maxTook             time.Duration // 0 = unchecked
	}
	tests := []struct {
		description string
		count       int
		stalePing   bool // run a timed-out Ping first (seqOff -1 refers to it)
		steps       []step
		expected    want
	}{
		{
			description: "positive: an ICMP error resolves the packet before its timeout",
			count:       1,
			steps:       []step{{wait: 5 * time.Millisecond, kind: Unreachable}},
			expected:    want{failures: 1, kinds: []ICMPErrorKind{Unreachable}, seqs: []int{0}, hopLimits: []int{}, maxTook: 5 * time.Millisecond},
		},
		{
			description: "positive: PathMTU is the smallest reported MTU",
			count:       2,
			steps: []step{
				{seqOff: 0, kind: PacketTooBig, mtu: 1400},
				{seqOff: 1, kind: PacketTooBig, mtu: 1280},
			},
			expected: want{failures: 2, kinds: []ICMPErrorKind{PacketTooBig, PacketTooBig}, seqs: []int{0, 1}, pathMTU: 1280, hopLimits: []int{}},
		},
		{
			description: "positive: mixed replies, ICMP error and timeout",
			count:       4,
			steps: []step{
				{seqOff: 0, reply: true, hop: 57},
				{seqOff: 1, kind: TimeExceeded},
				{seqOff: 2, skip: true},
				{wait: timeout, seqOff: 3, reply: true, hop: 56},
			},
			expected: want{successes: 2, failures: 2, kinds: []ICMPErrorKind{TimeExceeded}, seqs: []int{1}, hopLimits: []int{57, 56}},
		},
		{
			description: "negative: error for an unknown sequence is dropped",
			count:       1,
			steps:       []step{{seqOff: 100, kind: Unreachable}},
			expected:    want{failures: 1, hopLimits: []int{}},
		},
		{
			description: "negative: error after the reply was matched is ignored",
			count:       1,
			steps: []step{
				{seqOff: 0, reply: true, hop: 64, thenErr: true},
			},
			expected: want{successes: 1, hopLimits: []int{64}},
		},
		{
			description: "negative: error without a sequence is ignored",
			count:       1,
			steps:       []step{{seqOff: 0, kind: LocalError, noSeq: true}},
			expected:    want{failures: 1, hopLimits: []int{}},
		},
		{
			description: "boundary: error arriving exactly at the expiry instant counts once",
			count:       1,
			steps:       []step{{wait: timeout, seqOff: 0, kind: Unreachable}},
			expected:    want{failures: 1, anyErrs: true, hopLimits: []int{}},
		},
		{
			description: "corner: error for an earlier, timed-out Ping's sequence is ignored",
			count:       1,
			stalePing:   true,
			steps:       []step{{seqOff: -1, kind: Unreachable}},
			expected:    want{failures: 1, hopLimits: []int{}},
		},
	}

	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				e, err := New(WithFakeSuccess(true), WithTimeout(timeout))
				if err != nil {
					t.Fatalf("New: %v", err)
				}
				e.responder = func(netip.Addr, int) (time.Duration, bool) { return 0, false }
				ctx := context.Background()
				if err := e.Start(ctx); err != nil {
					t.Fatalf("Start: %v", err)
				}
				defer func() { _ = e.Close() }()

				if tc.stalePing {
					if _, err := e.Ping(ctx, target, 1, 0, PayloadSize(0)); err != nil {
						t.Fatalf("stale Ping: %v", err)
					}
				}

				base := sequence(e.seqNext.Load())
				done := make(chan Result, 1)
				start := time.Now()
				go func() {
					r, err := e.Ping(ctx, target, tc.count, 0, PayloadSize(0))
					if err != nil {
						t.Errorf("Ping: %v", err)
					}
					done <- r
				}()
				for _, s := range tc.steps {
					if s.wait > 0 {
						time.Sleep(s.wait)
					}
					synctest.Wait()
					seq := base + sequence(s.seqOff) //nolint:gosec // wrap intended
					switch {
					case s.skip:
					case s.reply:
						e.handleReply(e.shards[0], echoReply(seq, 8), s.hop, &net.UDPAddr{IP: net.IP(target.AsSlice())}, time.Now(), proto4, 0)
					default:
						e.handleICMPError(e.shards[0], icmpErrorEvent{
							dst: target, seq: seq, hasSeq: !s.noSeq,
							err: ICMPError{From: router, Kind: s.kind, MTU: s.mtu, Errno: syscall.EHOSTUNREACH},
						})
					}
					if s.thenErr {
						synctest.Wait()
						e.handleICMPError(e.shards[0], icmpErrorEvent{dst: target, seq: seq, hasSeq: true, err: ICMPError{Kind: Unreachable}})
					}
				}
				r := <-done
				took := time.Since(start)

				ex := tc.expected
				if r.Successes != ex.successes || r.Failures != ex.failures {
					t.Errorf("successes/failures = %d/%d, want %d/%d", r.Successes, r.Failures, ex.successes, ex.failures)
				}
				if !ex.anyErrs {
					var kinds []ICMPErrorKind
					var seqs []int
					for _, ie := range r.ICMPErrors {
						kinds = append(kinds, ie.Kind)
						seqs = append(seqs, ie.Seq)
					}
					if !slices.Equal(kinds, ex.kinds) || !slices.Equal(seqs, ex.seqs) {
						t.Errorf("ICMPErrors kinds/seqs = %v/%v, want %v/%v", kinds, seqs, ex.kinds, ex.seqs)
					}
				} else if len(r.ICMPErrors) > 1 {
					t.Errorf("len(ICMPErrors) = %d, want <= 1", len(r.ICMPErrors))
				}
				if r.PathMTU != ex.pathMTU {
					t.Errorf("PathMTU = %d, want %d", r.PathMTU, ex.pathMTU)
				}
				if !slices.Equal(r.HopLimits, ex.hopLimits) {
					t.Errorf("HopLimits = %v, want %v", r.HopLimits, ex.hopLimits)
				}
				if len(r.HopLimits) != len(r.RTTs) {
					t.Errorf("len(HopLimits) = %d, len(RTTs) = %d, want equal", len(r.HopLimits), len(r.RTTs))
				}
				if ex.maxTook > 0 && took > ex.maxTook {
					t.Errorf("Ping took %s, want <= %s (should not wait for timeout)", took, ex.maxTook)
				}
			})
		})
	}
}

// TestRecordFailure covers how failures update ICMPErrors and PathMTU.
func TestRecordFailure(t *testing.T) {
	type want struct {
		failures int
		errs     int
		pathMTU  int
		lastSeq  int
	}
	tests := []struct {
		description string
		start       Result
		ie          *ICMPError
		idx         int
		expected    want
	}{
		{"positive: timeout counts a failure only", Result{}, nil, 0, want{failures: 1}},
		{"positive: ICMP error is recorded with its packet index", Result{}, &ICMPError{Kind: Unreachable, Seq: 99}, 3, want{failures: 1, errs: 1, lastSeq: 3}},
		{"positive: first MTU sets PathMTU", Result{}, &ICMPError{Kind: PacketTooBig, MTU: 1400}, 0, want{failures: 1, errs: 1, pathMTU: 1400}},
		{"boundary: larger MTU keeps the smaller PathMTU", Result{PathMTU: 1280}, &ICMPError{Kind: PacketTooBig, MTU: 1500}, 0, want{failures: 1, errs: 1, pathMTU: 1280}},
		{"boundary: equal MTU leaves PathMTU unchanged", Result{PathMTU: 1400}, &ICMPError{Kind: PacketTooBig, MTU: 1400}, 0, want{failures: 1, errs: 1, pathMTU: 1400}},
		{"negative: zero MTU does not reset PathMTU", Result{PathMTU: 1400}, &ICMPError{Kind: Unreachable}, 0, want{failures: 1, errs: 1, pathMTU: 1400}},
		{"corner: local EMSGSIZE MTU counts towards PathMTU", Result{}, &ICMPError{Kind: LocalError, MTU: 1500, Errno: syscall.EMSGSIZE}, 1, want{failures: 1, errs: 1, pathMTU: 1500, lastSeq: 1}},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			r := tc.start
			recordFailure(&r, tc.ie, tc.idx)
			ex := tc.expected
			if r.Failures != ex.failures || len(r.ICMPErrors) != ex.errs || r.PathMTU != ex.pathMTU {
				t.Errorf("failures/errs/pathMTU = %d/%d/%d, want %d/%d/%d",
					r.Failures, len(r.ICMPErrors), r.PathMTU, ex.failures, ex.errs, ex.pathMTU)
			}
			if ex.errs > 0 && r.ICMPErrors[len(r.ICMPErrors)-1].Seq != ex.lastSeq {
				t.Errorf("Seq = %d, want %d", r.ICMPErrors[len(r.ICMPErrors)-1].Seq, ex.lastSeq)
			}
		})
	}
}

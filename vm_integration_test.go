//go:build vmtest && linux

package icmpengine_test

// Integration tests that need a real routed network and kernel settings the
// Nix build sandbox cannot provide. They run inside the microVMs defined in
// nix/microvms (see nix/README.md) and skip anywhere else.
//
// TestVMTopology* run in the "client" network namespace built by
// nix/microvms/topology.sh:
//
//	client 192.0.2.2/24        router 192.0.2.1 | 198.51.100.1     server 198.51.100.2/24
//	       2001:db8:1::2/64           2001:db8:1::1 | 2001:db8:2::1         2001:db8:2::2/64
//	                                  (router–server link MTU 1280)
//
// The router has unreachable / prohibit / blackhole routes for 203.0.113.1-3
// and 2001:db8:3::1-3, and ICMP rate limiting switched off so every probe
// gets its error.
//
// TestVMFamilies runs in guests booted with ipv6.disable=1 (VMTEST_MODE=ipv4only)
// or with an empty ping_group_range (VMTEST_MODE=noperm).

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/randomizedcoder/icmpengine"
)

const vmTimeout = 500 * time.Millisecond

var (
	server4    = netip.MustParseAddr("198.51.100.2")
	server6    = netip.MustParseAddr("2001:db8:2::2")
	router4    = netip.MustParseAddr("192.0.2.1")
	router6    = netip.MustParseAddr("2001:db8:1::1")
	unreach4   = netip.MustParseAddr("203.0.113.1")
	unreach6   = netip.MustParseAddr("2001:db8:3::1")
	prohibit4  = netip.MustParseAddr("203.0.113.2")
	prohibit6  = netip.MustParseAddr("2001:db8:3::2")
	blackhole4 = netip.MustParseAddr("203.0.113.3")
)

// requireVMMode skips unless the guest set VMTEST_MODE to mode. The VM checks
// treat any SKIP as a failure, so a mis-wired guest cannot pass silently.
func requireVMMode(t *testing.T, mode string) {
	t.Helper()
	if got := os.Getenv("VMTEST_MODE"); got != mode {
		t.Skipf("VMTEST_MODE=%q, want %q (runs inside the nix/microvms guests)", got, mode)
	}
}

// flushPMTU forgets path MTUs learned by earlier rows, so each row starts
// from the link MTU.
func flushPMTU(t *testing.T) {
	t.Helper()
	for _, args := range [][]string{{"route", "flush", "cache"}, {"-6", "route", "flush", "cache"}} {
		out, err := exec.Command("ip", args...).CombinedOutput() //nolint:gosec // G204: fixed arguments from the list above
		if err != nil {
			t.Fatalf("ip %s: %v: %s", strings.Join(args, " "), err, out)
		}
	}
}

func startEngine(t *testing.T, opts ...icmpengine.Option) *icmpengine.Engine {
	t.Helper()
	opts = append([]icmpengine.Option{icmpengine.WithTimeout(vmTimeout), icmpengine.WithLogger(nil)}, opts...)
	e, err := icmpengine.New(opts...)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := e.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _ = e.Close() })
	return e
}

// vmWant is the expected outcome of one Ping.
type vmWant struct {
	successes, failures int
	kinds               []icmpengine.ICMPErrorKind // Kind of each ICMPError, in order (nil = none)
	from                netip.Addr                 // sender of every ICMP error (zero = not checked)
	code                int                        // raw ICMP code of every error (-1 = not checked)
	pathMTU             int
	hopLimit            int           // every HopLimits entry (0 = not checked)
	minTook             time.Duration // lower bound on Result.Duration
}

// checkVMResult compares r against ex.
func checkVMResult(t *testing.T, r icmpengine.Result, ex vmWant) {
	t.Helper()
	if r.Successes != ex.successes || r.Failures != ex.failures {
		t.Errorf("successes/failures = %d/%d, want %d/%d", r.Successes, r.Failures, ex.successes, ex.failures)
	}
	kinds := make([]icmpengine.ICMPErrorKind, 0, len(r.ICMPErrors))
	for _, ie := range r.ICMPErrors {
		kinds = append(kinds, ie.Kind)
		if ex.from.IsValid() && ie.From != ex.from {
			t.Errorf("ICMPError[%d].From = %v, want %v", ie.Seq, ie.From, ex.from)
		}
		if ex.code >= 0 && int(ie.Code) != ex.code {
			t.Errorf("ICMPError[%d].Code = %d, want %d", ie.Seq, ie.Code, ex.code)
		}
	}
	if !slices.Equal(kinds, ex.kinds) {
		t.Errorf("ICMPErrors kinds = %v, want %v", kinds, ex.kinds)
	}
	if r.PathMTU != ex.pathMTU {
		t.Errorf("PathMTU = %d, want %d", r.PathMTU, ex.pathMTU)
	}
	if ex.hopLimit != 0 {
		for i, h := range r.HopLimits {
			if h != ex.hopLimit {
				t.Errorf("HopLimits[%d] = %d, want %d", i, h, ex.hopLimit)
			}
		}
	}
	if len(r.HopLimits) != len(r.RTTs) || len(r.RTTs) != r.Successes {
		t.Errorf("len(HopLimits)/len(RTTs)/Successes = %d/%d/%d, want equal", len(r.HopLimits), len(r.RTTs), r.Successes)
	}
	if r.Duration < ex.minTook {
		t.Errorf("Duration = %s, want >= %s", r.Duration, ex.minTook)
	}
}

func repeat(k icmpengine.ICMPErrorKind, n int) []icmpengine.ICMPErrorKind {
	return slices.Repeat([]icmpengine.ICMPErrorKind{k}, n)
}

// TestVMTopology pings across the client–router–server topology and checks
// replies, hop limits and the ICMP errors the router sends back.
func TestVMTopology(t *testing.T) {
	requireVMMode(t, "topology")
	const (
		tooBig = icmpengine.PacketTooBig
		local  = icmpengine.LocalError
	)
	// Largest payloads that fit the 1280-byte router–server link.
	const fit4, fit6 = 1280 - 20 - 8, 1280 - 40 - 8

	tests := []struct {
		description string
		target      netip.Addr
		opts        []icmpengine.Option
		payload     int
		expected    vmWant
	}{
		{
			description: "positive: v4 echo through the router",
			target:      server4,
			expected:    vmWant{successes: 3, code: -1, hopLimit: 63},
		},
		{
			description: "positive: v6 echo through the router",
			target:      server6,
			expected:    vmWant{successes: 3, code: -1, hopLimit: 63},
		},
		{
			description: "positive: TTL 1 expires at the router (v4)",
			target:      server4,
			opts:        []icmpengine.Option{icmpengine.WithTTL(1)},
			expected:    vmWant{failures: 3, kinds: repeat(icmpengine.TimeExceeded, 3), from: router4, code: 0},
		},
		{
			description: "positive: hop limit 1 expires at the router (v6)",
			target:      server6,
			opts:        []icmpengine.Option{icmpengine.WithTTL(1)},
			expected:    vmWant{failures: 3, kinds: repeat(icmpengine.TimeExceeded, 3), from: router6, code: 0},
		},
		{
			description: "positive: DF probe larger than the link gets frag-needed, then local EMSGSIZE (v4)",
			target:      server4,
			opts:        []icmpengine.Option{icmpengine.WithDontFragment(true)},
			payload:     1400,
			expected:    vmWant{failures: 3, kinds: []icmpengine.ICMPErrorKind{tooBig, local, local}, code: -1, pathMTU: 1280},
		},
		{
			description: "positive: DF probe larger than the link gets packet-too-big, then local EMSGSIZE (v6)",
			target:      server6,
			opts:        []icmpengine.Option{icmpengine.WithDontFragment(true)},
			payload:     1400,
			expected:    vmWant{failures: 3, kinds: []icmpengine.ICMPErrorKind{tooBig, local, local}, code: -1, pathMTU: 1280},
		},
		{
			description: "positive: unreachable route (v4) is host-unreachable from the router",
			target:      unreach4,
			expected:    vmWant{failures: 3, kinds: repeat(icmpengine.Unreachable, 3), from: router4, code: 1},
		},
		{
			description: "positive: unreachable route (v6) is no-route from the router",
			target:      unreach6,
			expected:    vmWant{failures: 3, kinds: repeat(icmpengine.Unreachable, 3), from: router6, code: 0},
		},
		{
			description: "positive: prohibit route (v4) is admin-prohibited",
			target:      prohibit4,
			expected:    vmWant{failures: 3, kinds: repeat(icmpengine.Unreachable, 3), from: router4, code: 13},
		},
		{
			description: "positive: prohibit route (v6) is admin-prohibited",
			target:      prohibit6,
			expected:    vmWant{failures: 3, kinds: repeat(icmpengine.Unreachable, 3), from: router6, code: 1},
		},
		{
			description: "negative: blackhole route times out with no ICMP error",
			target:      blackhole4,
			expected:    vmWant{failures: 3, code: -1, minTook: 3 * vmTimeout},
		},
		{
			description: "negative: without DF the first oversize probe still learns the MTU, later ones fragment (v4)",
			target:      server4,
			payload:     1400,
			expected:    vmWant{successes: 2, failures: 1, kinds: []icmpengine.ICMPErrorKind{tooBig}, code: -1, pathMTU: 1280, hopLimit: 63},
		},
		{
			description: "boundary: DF payload exactly fills the 1280 MTU (v4)",
			target:      server4,
			opts:        []icmpengine.Option{icmpengine.WithDontFragment(true)},
			payload:     fit4,
			expected:    vmWant{successes: 3, code: -1, hopLimit: 63},
		},
		{
			description: "boundary: DF payload one byte over the MTU (v4)",
			target:      server4,
			opts:        []icmpengine.Option{icmpengine.WithDontFragment(true)},
			payload:     fit4 + 1,
			expected:    vmWant{failures: 3, kinds: []icmpengine.ICMPErrorKind{tooBig, local, local}, code: -1, pathMTU: 1280},
		},
		{
			description: "boundary: DF payload exactly fills the 1280 MTU (v6)",
			target:      server6,
			opts:        []icmpengine.Option{icmpengine.WithDontFragment(true)},
			payload:     fit6,
			expected:    vmWant{successes: 3, code: -1, hopLimit: 63},
		},
		{
			description: "boundary: TTL 2 just reaches the server",
			target:      server4,
			opts:        []icmpengine.Option{icmpengine.WithTTL(2)},
			expected:    vmWant{successes: 3, code: -1, hopLimit: 63},
		},
	}

	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			flushPMTU(t)
			e := startEngine(t, tc.opts...)
			r, err := e.Ping(context.Background(), tc.target, 3, 0, icmpengine.PayloadSize(tc.payload))
			if err != nil {
				t.Fatalf("Ping: %v", err)
			}
			checkVMResult(t, r, tc.expected)
		})
	}
}

// TestVMTopologyConcurrent checks that concurrent Pings with different
// outcomes do not leak replies or errors into each other.
func TestVMTopologyConcurrent(t *testing.T) {
	requireVMMode(t, "topology")
	ok := vmWant{successes: 3, code: -1, hopLimit: 63}

	tests := []struct {
		description string
		run         func(t *testing.T) []icmpengine.Result
		expected    []vmWant
	}{
		{
			description: "corner: mixed fleet through one engine with PingAll",
			run: func(t *testing.T) []icmpengine.Result {
				e := startEngine(t)
				rs, err := e.PingAll(context.Background(), 0, []icmpengine.Target{
					{Addr: server4, Count: 3},
					{Addr: server6, Count: 3},
					{Addr: unreach4, Count: 3},
					{Addr: blackhole4, Count: 3},
				})
				if err != nil {
					t.Fatalf("PingAll: %v", err)
				}
				return rs
			},
			expected: []vmWant{
				ok,
				ok,
				{failures: 3, kinds: repeat(icmpengine.Unreachable, 3), from: router4, code: 1},
				{failures: 3, code: -1, minTook: 3 * vmTimeout},
			},
		},
		{
			description: "corner: TTL-1 errors and TTL-64 replies for the same address at once",
			run: func(t *testing.T) []icmpengine.Result {
				short := startEngine(t, icmpengine.WithTTL(1))
				long := startEngine(t)
				rs := make([]icmpengine.Result, 2)
				var wg sync.WaitGroup
				for i, e := range []*icmpengine.Engine{short, long} {
					wg.Go(func() {
						r, err := e.Ping(context.Background(), server4, 5, 20*time.Millisecond)
						if err != nil {
							t.Errorf("Ping %d: %v", i, err)
						}
						rs[i] = r
					})
				}
				wg.Wait()
				return rs
			},
			expected: []vmWant{
				{failures: 5, kinds: repeat(icmpengine.TimeExceeded, 5), from: router4, code: 0},
				{successes: 5, code: -1, hopLimit: 63},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			flushPMTU(t)
			rs := tc.run(t)
			if len(rs) != len(tc.expected) {
				t.Fatalf("got %d results, want %d", len(rs), len(tc.expected))
			}
			for i, ex := range tc.expected {
				t.Run(rs[i].IP.String(), func(t *testing.T) { checkVMResult(t, rs[i], ex) })
			}
		})
	}
}

// warnCounter counts slog records at Warn or above.
type warnCounter struct{ n *atomic.Int64 }

func (h warnCounter) Enabled(context.Context, slog.Level) bool { return true }
func (h warnCounter) Handle(_ context.Context, r slog.Record) error {
	if r.Level >= slog.LevelWarn {
		h.n.Add(1)
	}
	return nil
}
func (h warnCounter) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h warnCounter) WithGroup(string) slog.Handler      { return h }

// TestVMFamilies checks Start and Ping on kernels without IPv6 and without
// ping-socket permission.
func TestVMFamilies(t *testing.T) {
	lo4 := netip.MustParseAddr("127.0.0.1")
	lo6 := netip.MustParseAddr("::1")

	type want struct {
		startErr   bool  // Start must fail
		startErrIs error // errors.Is target for the Start error
		hint       bool  // Start error carries the ping_group_range hint
		warns      int64 // Warn log records during Start
		pingErrIs  error // errors.Is target for the Ping error (nil = no error)
		successes  int   // Ping successes
	}
	tests := []struct {
		description string
		mode        string
		opts        []icmpengine.Option
		target      netip.Addr
		expected    want
	}{
		{
			description: "positive: kernel without IPv6 still pings IPv4, warning once",
			mode:        "ipv4only",
			target:      lo4,
			expected:    want{warns: 1, successes: 3},
		},
		{
			description: "negative: IPv6 ping on a kernel without IPv6",
			mode:        "ipv4only",
			target:      lo6,
			expected:    want{warns: 1, pingErrIs: icmpengine.ErrFamilyUnavailable},
		},
		{
			description: "boundary: WithIPv6(false) on a kernel without IPv6 does not warn",
			mode:        "ipv4only",
			opts:        []icmpengine.Option{icmpengine.WithIPv6(false)},
			target:      lo4,
			expected:    want{successes: 3},
		},
		{
			description: "negative: no ping-socket permission fails Start with the hint",
			mode:        "noperm",
			expected:    want{startErr: true, startErrIs: syscall.EACCES, hint: true, warns: 2},
		},
		{
			description: "boundary: IPv6-only engine is also governed by ping_group_range",
			mode:        "noperm",
			opts:        []icmpengine.Option{icmpengine.WithIPv4(false)},
			expected:    want{startErr: true, startErrIs: syscall.EACCES, hint: true, warns: 1},
		},
		{
			description: "corner: fake-success mode needs no permission",
			mode:        "noperm",
			opts:        []icmpengine.Option{icmpengine.WithFakeSuccess(true)},
			target:      lo4,
			expected:    want{successes: 3},
		},
	}

	mode := os.Getenv("VMTEST_MODE")
	if mode != "ipv4only" && mode != "noperm" {
		t.Skipf("VMTEST_MODE=%q, want ipv4only or noperm (runs inside the nix/microvms guests)", mode)
	}
	for _, tc := range tests {
		if tc.mode != mode {
			continue // another guest runs this row
		}
		t.Run(tc.description, func(t *testing.T) {
			var warns atomic.Int64
			opts := append([]icmpengine.Option{
				icmpengine.WithTimeout(vmTimeout),
				icmpengine.WithLogger(slog.New(warnCounter{&warns})),
			}, tc.opts...)
			e, err := icmpengine.New(opts...)
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			defer func() { _ = e.Close() }()

			ex := tc.expected
			err = e.Start(context.Background())
			if got := warns.Load(); got != ex.warns {
				t.Errorf("Warn records = %d, want %d", got, ex.warns)
			}
			if ex.startErr {
				if err == nil {
					t.Fatal("Start = nil, want an error")
				}
				if !errors.Is(err, ex.startErrIs) {
					t.Errorf("Start error = %v, want errors.Is %v", err, ex.startErrIs)
				}
				if ex.hint && !strings.Contains(err.Error(), "ping_group_range") {
					t.Errorf("Start error = %v, want the ping_group_range hint", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Start: %v", err)
			}

			r, err := e.Ping(context.Background(), tc.target, 3, 0)
			if ex.pingErrIs != nil {
				if !errors.Is(err, ex.pingErrIs) {
					t.Errorf("Ping error = %v, want %v", err, ex.pingErrIs)
				}
				return
			}
			if err != nil {
				t.Fatalf("Ping: %v", err)
			}
			if r.Successes != ex.successes {
				t.Errorf("Successes = %d, want %d", r.Successes, ex.successes)
			}
		})
	}
}

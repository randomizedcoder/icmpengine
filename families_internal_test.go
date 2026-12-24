package icmpengine

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/icmp"
)

// realICMP reports whether a non-privileged ICMP socket of the given network
// can be opened here (ping_group_range permitting, family enabled).
func realICMP(network, address string) bool {
	c, err := icmp.ListenPacket(network, address)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

// TestOpenSocketsFamilies covers best-effort per-family socket opening and the
// WithIPv4/WithIPv6 options. Listen and configure failures are injected per
// family; a nil injected error means "use the real socket".
func TestOpenSocketsFamilies(t *testing.T) {
	v4 := netip.MustParseAddr("127.0.0.1")
	v6 := netip.MustParseAddr("::1")
	real4, real6 := realICMP("udp4", "0.0.0.0"), realICMP("udp6", "::")

	type want struct {
		newErr   error // errors.Is target from New; nil = success
		startErr error // errors.Is target from Start; nil = success
		hint     bool  // Start error carries the ping_group_range hint
		avail4   bool
		avail6   bool
	}
	tests := []struct {
		description string
		opts        []Option
		listen4     error // injected listen error for IPv4 (nil = real)
		listen6     error
		cfg6        error // injected configure error for IPv6
		needReal4   bool  // row opens a real IPv4 socket
		needReal6   bool
		expected    want
	}{
		{
			description: "positive: both families open",
			needReal4:   true, needReal6: true,
			expected: want{avail4: true, avail6: true},
		},
		{
			description: "positive: IPv6 disabled by option is never opened",
			opts:        []Option{WithIPv6(false)},
			listen6:     errors.New("must not be called"),
			needReal4:   true,
			expected:    want{avail4: true},
		},
		{
			description: "positive: IPv4 disabled by option is never opened",
			opts:        []Option{WithIPv4(false)},
			listen4:     errors.New("must not be called"),
			needReal6:   true,
			expected:    want{avail6: true},
		},
		{
			description: "positive: IPv6 kernel-disabled leaves IPv4 working (reported bug)",
			listen6:     syscall.EAFNOSUPPORT,
			needReal4:   true,
			expected:    want{avail4: true},
		},
		{
			description: "positive: IPv4 denied, IPv6 works",
			listen4:     syscall.EACCES,
			needReal6:   true,
			expected:    want{avail6: true},
		},
		{
			description: "negative: both families fail",
			listen4:     syscall.EACCES,
			listen6:     syscall.EACCES,
			expected:    want{startErr: syscall.EACCES, hint: true},
		},
		{
			description: "negative: both families disabled",
			opts:        []Option{WithIPv4(false), WithIPv6(false)},
			expected:    want{newErr: ErrNoFamilies},
		},
		{
			description: "boundary: IPv6 opens but configuring it fails",
			cfg6:        syscall.EINVAL,
			needReal4:   true, needReal6: true,
			expected: want{avail4: true},
		},
		{
			description: "corner: explicit IPv4 source that cannot bind fails Start",
			opts:        []Option{WithSource(netip.MustParseAddr("192.0.2.1"))},
			needReal4:   true, needReal6: true,
			expected: want{startErr: syscall.EADDRNOTAVAIL},
		},
		{
			description: "corner: fake-success mode opens nothing and allows both",
			opts:        []Option{WithFakeSuccess(true)},
			listen4:     errors.New("must not be called"),
			listen6:     errors.New("must not be called"),
			expected:    want{avail4: true, avail6: true},
		},
	}

	origListen, origConfigure := listenPacket, configure
	t.Cleanup(func() { listenPacket, configure = origListen, origConfigure })

	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			if (tc.needReal4 && !real4) || (tc.needReal6 && !real6) {
				t.Skip("non-privileged ICMP socket unavailable for this family")
			}
			var listened []string
			listenPacket = func(network, address string) (*icmp.PacketConn, error) {
				listened = append(listened, network)
				if network == "udp4" && tc.listen4 != nil {
					return nil, tc.listen4
				}
				if network == "udp6" && tc.listen6 != nil {
					return nil, tc.listen6
				}
				return origListen(network, address)
			}
			configure = func(sock *icmp.PacketConn, p protocol, dscp, ttl int, df bool) error {
				if p == proto6 && tc.cfg6 != nil {
					return tc.cfg6
				}
				return origConfigure(sock, p, dscp, ttl, df)
			}

			e, err := New(tc.opts...)
			if tc.expected.newErr != nil {
				if !errors.Is(err, tc.expected.newErr) {
					t.Fatalf("New err = %v, want %v", err, tc.expected.newErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			t.Cleanup(func() { _ = e.Close() })

			err = e.Start(context.Background())
			if tc.expected.startErr != nil {
				if !errors.Is(err, tc.expected.startErr) {
					t.Fatalf("Start err = %v, want %v", err, tc.expected.startErr)
				}
				if tc.expected.hint && !strings.Contains(err.Error(), "ping_group_range") {
					t.Errorf("Start err %q lacks the ping_group_range hint", err)
				}
				if len(e.sockets) != 0 {
					t.Errorf("%d sockets left open after failed Start", len(e.sockets))
				}
				return
			}
			if err != nil {
				t.Fatalf("Start: %v", err)
			}
			for _, n := range listened {
				if (n == "udp4" && !e.enabled(proto4)) || (n == "udp6" && !e.enabled(proto6)) {
					t.Errorf("listened on disabled family %s", n)
				}
			}

			for _, f := range []struct {
				addr  netip.Addr
				avail bool
			}{{v4, tc.expected.avail4}, {v6, tc.expected.avail6}} {
				// count 0 checks family availability without sending.
				_, perr := e.Ping(context.Background(), f.addr, 0, 0)
				if f.avail && perr != nil {
					t.Errorf("Ping %s: %v, want nil", f.addr, perr)
				}
				if !f.avail && !errors.Is(perr, ErrFamilyUnavailable) {
					t.Errorf("Ping %s: %v, want ErrFamilyUnavailable", f.addr, perr)
				}
			}
		})
	}
}

// TestOpenSocketsPartial checks that a family gets all of its sockets or none:
// when one fails to open, those opened before it are closed.
func TestOpenSocketsPartial(t *testing.T) {
	if !realICMP("udp4", "0.0.0.0") || !realICMP("udp6", "::") {
		t.Skip("needs non-privileged ICMP sockets of both families")
	}
	const sockets = 4
	type outcome struct {
		started    bool
		hint       bool // Start's error carries the ping_group_range hint
		open4      int  // sockets the engine holds
		open6      int
		leaked     int // sockets opened, not closed, and not held by the engine
		available4 bool
		available6 bool
	}
	tests := []struct {
		description string
		opts        []Option
		fail4       func(i int) bool // whether the i-th IPv4 open (from 1) fails
		fail6       func(i int) bool
		expected    outcome
	}{
		{
			description: "positive: none fail",
			expected:    outcome{started: true, open4: sockets, open6: sockets, available4: true, available6: true},
		},
		{
			description: "negative: every IPv4 socket fails",
			fail4:       func(int) bool { return true },
			expected:    outcome{started: true, open6: sockets, available6: true},
		},
		{
			description: "boundary: only the last IPv4 socket fails",
			fail4:       func(i int) bool { return i == sockets },
			expected:    outcome{started: true, open6: sockets, available6: true},
		},
		{
			description: "corner: the 3rd IPv4 socket fails and WithSource is IPv4",
			opts:        []Option{WithSource(netip.MustParseAddr("127.0.0.1"))},
			fail4:       func(i int) bool { return i == 3 },
			expected:    outcome{},
		},
		{
			description: "corner: the 3rd socket of both families fails",
			fail4:       func(i int) bool { return i == 3 },
			fail6:       func(i int) bool { return i == 3 },
			expected:    outcome{hint: true},
		},
	}

	origListen := listenPacket
	t.Cleanup(func() { listenPacket = origListen })

	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			var opened []*icmp.PacketConn
			calls := map[string]int{}
			listenPacket = func(network, address string) (*icmp.PacketConn, error) {
				calls[network]++
				fail := tc.fail4
				if network == "udp6" {
					fail = tc.fail6
				}
				if fail != nil && fail(calls[network]) {
					return nil, syscall.EMFILE
				}
				c, err := origListen(network, address)
				if err == nil {
					opened = append(opened, c)
				}
				return c, err
			}
			e, err := New(append([]Option{WithSockets(sockets)}, tc.opts...)...)
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			err = e.Start(context.Background())
			defer func() { _ = e.Close() }()
			if err != nil && !errors.Is(err, syscall.EMFILE) {
				t.Errorf("Start: %v, want EMFILE", err)
			}

			e.mu.Lock()
			got := outcome{
				started:    err == nil,
				hint:       err != nil && strings.Contains(err.Error(), "ping_group_range"),
				open4:      len(e.sockets[proto4]),
				open6:      len(e.sockets[proto6]),
				available4: e.available[proto4],
				available6: e.available[proto6],
			}
			e.mu.Unlock()
			for _, c := range opened {
				// A closed socket refuses a deadline.
				if c.SetWriteDeadline(time.Time{}) == nil {
					got.leaked++
				}
			}
			got.leaked -= got.open4 + got.open6
			if got != tc.expected {
				t.Errorf("got %+v, want %+v", got, tc.expected)
			}
		})
	}
}

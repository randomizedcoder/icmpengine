//go:build linux

package icmpengine

import (
	"context"
	"testing"

	"golang.org/x/sys/unix"
)

// TestApplyDontFragmentSetsSockopt is a white-box check of the path MTU
// discovery mode WithDontFragment leaves on each socket. The option is on or
// off, so there is no boundary to test.
func TestApplyDontFragmentSetsSockopt(t *testing.T) {
	// The mode of a socket nobody set the option on depends on the
	// net.ipv4.ip_no_pmtu_disc sysctl, so the "off" rows only require that it
	// is not PROBE.
	const notProbe = -1

	tests := []struct {
		description  string
		dontFragment bool
		proto        protocol
		sockets      int
		level, opt   int
		expected     int
	}{
		{"positive: on sets PROBE on the IPv4 socket", true, proto4, 1, unix.IPPROTO_IP, unix.IP_MTU_DISCOVER, unix.IP_PMTUDISC_PROBE},
		{"positive: on sets PROBE on the IPv6 socket", true, proto6, 1, unix.IPPROTO_IPV6, unix.IPV6_MTU_DISCOVER, unix.IPV6_PMTUDISC_PROBE},
		{"negative: off leaves the IPv4 socket alone", false, proto4, 1, unix.IPPROTO_IP, unix.IP_MTU_DISCOVER, notProbe},
		{"negative: off leaves the IPv6 socket alone", false, proto6, 1, unix.IPPROTO_IPV6, unix.IPV6_MTU_DISCOVER, notProbe},
		{"corner: on sets PROBE on both of 2 IPv4 sockets", true, proto4, 2, unix.IPPROTO_IP, unix.IP_MTU_DISCOVER, unix.IP_PMTUDISC_PROBE},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			eng, err := New(WithLogger(nil), WithDontFragment(tc.dontFragment), WithSockets(tc.sockets))
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			if err := eng.Start(context.Background()); err != nil {
				t.Skipf("non-privileged ICMP unavailable: %v", err)
			}
			defer func() { _ = eng.Close() }()

			socks := eng.sockets[tc.proto]
			if len(socks) == 0 {
				t.Skip("address family unavailable")
			}
			if len(socks) != tc.sockets {
				t.Fatalf("%d sockets, want %d", len(socks), tc.sockets)
			}
			for i, sock := range socks {
				rc, err := socketRawConn(sock, tc.proto)
				if err != nil {
					t.Fatalf("socketRawConn: %v", err)
				}
				var got int
				var gerr error
				if cerr := rc.Control(func(fd uintptr) {
					got, gerr = unix.GetsockoptInt(int(fd), tc.level, tc.opt)
				}); cerr != nil {
					t.Fatalf("control: %v", cerr)
				}
				if gerr != nil {
					t.Fatalf("getsockopt: %v", gerr)
				}
				if tc.expected == notProbe {
					if got == unix.IP_PMTUDISC_PROBE {
						t.Errorf("socket %d: mtu discover = %d (PROBE), want it unset", i, got)
					}
				} else if got != tc.expected {
					t.Errorf("socket %d: mtu discover = %d, want %d (PROBE)", i, got, tc.expected)
				}
			}
		})
	}
}

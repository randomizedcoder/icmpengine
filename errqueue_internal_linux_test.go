//go:build linux

package icmpengine

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// cmsgBytes encodes one control message (header + data, padded) in the
// kernel's native layout, without unsafe.
func cmsgBytes(level, typ int32, data []byte) []byte {
	b := make([]byte, unix.CmsgSpace(len(data)))
	ne := binary.NativeEndian
	l := unix.CmsgLen(len(data))
	var off int
	if unix.SizeofCmsghdr == 16 { // 64-bit: size_t cmsg_len
		ne.PutUint64(b[0:8], uint64(l))
		off = 8
	} else {
		ne.PutUint32(b[0:4], uint32(l))
		off = 4
	}
	ne.PutUint32(b[off:off+4], uint32(level))
	ne.PutUint32(b[off+4:off+8], uint32(typ))
	copy(b[unix.CmsgLen(0):], data)
	return b
}

// extErr encodes a struct sock_extended_err followed by an offender sockaddr.
func extErr(errno syscall.Errno, origin, typ, code uint8, info uint32, offender []byte) []byte {
	b := make([]byte, sizeofSockExtendedErr, sizeofSockExtendedErr+len(offender))
	ne := binary.NativeEndian
	ne.PutUint32(b[0:4], uint32(errno))
	b[4], b[5], b[6] = origin, typ, code
	ne.PutUint32(b[8:12], info)
	return append(b, offender...)
}

// sin / sin6 encode sockaddr_in / sockaddr_in6; unspec encodes AF_UNSPEC.
func sin(a string) []byte {
	b := make([]byte, unix.SizeofSockaddrInet4)
	binary.NativeEndian.PutUint16(b[0:2], unix.AF_INET)
	ip := netip.MustParseAddr(a).As4()
	copy(b[4:8], ip[:])
	return b
}

func sin6(a string) []byte {
	b := make([]byte, unix.SizeofSockaddrInet6)
	binary.NativeEndian.PutUint16(b[0:2], unix.AF_INET6)
	ip := netip.MustParseAddr(a).As16()
	copy(b[8:24], ip[:])
	return b
}

func unspec() []byte { return make([]byte, unix.SizeofSockaddrInet4) }

// echoReq is the original echo request header returned with an error.
func echoReq(v6 bool, seq uint16) []byte {
	b := make([]byte, 8)
	b[0] = 8
	if v6 {
		b[0] = 128
	}
	binary.BigEndian.PutUint16(b[6:8], seq)
	return b
}

// TestParseErrQueueMsg decodes hand-built error-queue messages.
func TestParseErrQueueMsg(t *testing.T) {
	dst4 := netip.MustParseAddr("8.8.8.8")
	dst6 := netip.MustParseAddr("2001:db8::8")
	rtr4, rtr6 := "192.0.2.254", "2001:db8::fe"
	v4err := func(data []byte) []byte { return cmsgBytes(unix.SOL_IP, unix.IP_RECVERR, data) }
	v6err := func(data []byte) []byte { return cmsgBytes(unix.SOL_IPV6, unix.IPV6_RECVERR, data) }
	ttlCmsg := cmsgBytes(unix.SOL_IP, unix.IP_TTL, []byte{64, 0, 0, 0})

	type want struct {
		err    bool // parse must fail
		kind   ICMPErrorKind
		typ    uint8
		code   uint8
		mtu    int
		from   string // "" = zero Addr
		errno  syscall.Errno
		seq    sequence
		hasSeq bool
		// nonce quoted with the echo request, if 8 payload bytes of it came back
		nonce    uint64
		hasNonce bool
	}
	// quoted is an echo request header followed by n payload bytes 1, 2, 3...
	quoted := func(v6 bool, seq uint16, n int) []byte {
		b := echoReq(v6, seq)
		for i := range n {
			b = append(b, byte(i+1))
		}
		return b
	}
	tests := []struct {
		description string
		payload     []byte
		oob         []byte
		dst         netip.Addr
		expected    want
	}{
		{
			description: "boundary: 7 payload bytes quoted, one short of the nonce",
			payload:     quoted(false, 7, 7),
			oob:         v4err(extErr(syscall.EHOSTUNREACH, eeOriginICMP, 3, 1, 0, sin(rtr4))),
			dst:         dst4,
			expected:    want{kind: Unreachable, typ: 3, code: 1, from: rtr4, errno: syscall.EHOSTUNREACH, seq: 7, hasSeq: true},
		},
		{
			description: "boundary: 8 payload bytes quoted, the nonce",
			payload:     quoted(false, 7, 8),
			oob:         v4err(extErr(syscall.EHOSTUNREACH, eeOriginICMP, 3, 1, 0, sin(rtr4))),
			dst:         dst4,
			expected:    want{kind: Unreachable, typ: 3, code: 1, from: rtr4, errno: syscall.EHOSTUNREACH, seq: 7, hasSeq: true, nonce: 0x0102030405060708, hasNonce: true},
		},
		{
			description: "positive: more than the nonce quoted",
			payload:     quoted(false, 7, 56),
			oob:         v4err(extErr(syscall.EHOSTUNREACH, eeOriginICMP, 3, 1, 0, sin(rtr4))),
			dst:         dst4,
			expected:    want{kind: Unreachable, typ: 3, code: 1, from: rtr4, errno: syscall.EHOSTUNREACH, seq: 7, hasSeq: true, nonce: 0x0102030405060708, hasNonce: true},
		},
		{
			description: "positive: IPv6 error quotes the nonce",
			payload:     quoted(true, 7, 8),
			oob:         v6err(extErr(syscall.EHOSTUNREACH, eeOriginICMP6, 1, 0, 0, sin6(rtr6))),
			dst:         dst6,
			expected:    want{kind: Unreachable, typ: 1, code: 0, from: rtr6, errno: syscall.EHOSTUNREACH, seq: 7, hasSeq: true, nonce: 0x0102030405060708, hasNonce: true},
		},
		{
			description: "positive: IPv4 fragmentation needed carries the MTU",
			payload:     echoReq(false, 7),
			oob:         v4err(extErr(syscall.EMSGSIZE, eeOriginICMP, 3, 4, 1400, sin(rtr4))),
			dst:         dst4,
			expected:    want{kind: PacketTooBig, typ: 3, code: 4, mtu: 1400, from: rtr4, errno: syscall.EMSGSIZE, seq: 7, hasSeq: true},
		},
		{
			description: "positive: IPv4 host unreachable",
			payload:     echoReq(false, 9),
			oob:         v4err(extErr(syscall.EHOSTUNREACH, eeOriginICMP, 3, 1, 0, sin(rtr4))),
			dst:         dst4,
			expected:    want{kind: Unreachable, typ: 3, code: 1, from: rtr4, errno: syscall.EHOSTUNREACH, seq: 9, hasSeq: true},
		},
		{
			description: "positive: IPv4 TTL exceeded (captured from a real ping socket)",
			payload:     echoReq(false, 4242),
			oob:         v4err(extErr(syscall.EHOSTUNREACH, eeOriginICMP, 11, 0, 0, sin(rtr4))),
			dst:         dst4,
			expected:    want{kind: TimeExceeded, typ: 11, from: rtr4, errno: syscall.EHOSTUNREACH, seq: 4242, hasSeq: true},
		},
		{
			description: "positive: IPv4 parameter problem",
			payload:     echoReq(false, 1),
			oob:         v4err(extErr(syscall.EPROTO, eeOriginICMP, 12, 0, 0, sin(rtr4))),
			dst:         dst4,
			expected:    want{kind: ParameterProblem, typ: 12, from: rtr4, errno: syscall.EPROTO, seq: 1, hasSeq: true},
		},
		{
			description: "positive: IPv6 packet too big carries the MTU",
			payload:     echoReq(true, 3),
			oob:         v6err(extErr(syscall.EMSGSIZE, eeOriginICMP6, 2, 0, 1280, sin6(rtr6))),
			dst:         dst6,
			expected:    want{kind: PacketTooBig, typ: 2, mtu: 1280, from: rtr6, errno: syscall.EMSGSIZE, seq: 3, hasSeq: true},
		},
		{
			description: "positive: IPv6 destination unreachable",
			payload:     echoReq(true, 5),
			oob:         v6err(extErr(syscall.EHOSTUNREACH, eeOriginICMP6, 1, 3, 0, sin6(rtr6))),
			dst:         dst6,
			expected:    want{kind: Unreachable, typ: 1, code: 3, from: rtr6, errno: syscall.EHOSTUNREACH, seq: 5, hasSeq: true},
		},
		{
			description: "positive: IPv6 hop limit exceeded",
			payload:     echoReq(true, 6),
			oob:         v6err(extErr(syscall.EHOSTUNREACH, eeOriginICMP6, 3, 0, 0, sin6(rtr6))),
			dst:         dst6,
			expected:    want{kind: TimeExceeded, typ: 3, from: rtr6, errno: syscall.EHOSTUNREACH, seq: 6, hasSeq: true},
		},
		{
			description: "positive: local EMSGSIZE has the MTU but no packet (captured from a real ping socket)",
			payload:     nil,
			oob:         v4err(extErr(syscall.EMSGSIZE, eeOriginLocal, 0, 0, 1500, unspec())),
			dst:         dst4,
			expected:    want{kind: LocalError, mtu: 1500, errno: syscall.EMSGSIZE},
		},
		{
			description: "boundary: minimum lengths (16-byte ee + sockaddr_in, 8-byte payload)",
			payload:     echoReq(false, 0),
			oob:         v4err(extErr(syscall.EHOSTUNREACH, eeOriginICMP, 3, 0, 0, sin(rtr4))),
			dst:         dst4,
			expected:    want{kind: Unreachable, typ: 3, from: rtr4, errno: syscall.EHOSTUNREACH, seq: 0, hasSeq: true},
		},
		{
			description: "boundary: sequence 65535",
			payload:     echoReq(false, 65535),
			oob:         v4err(extErr(syscall.EHOSTUNREACH, eeOriginICMP, 3, 1, 0, sin(rtr4))),
			dst:         dst4,
			expected:    want{kind: Unreachable, typ: 3, code: 1, from: rtr4, errno: syscall.EHOSTUNREACH, seq: 65535, hasSeq: true},
		},
		{
			description: "boundary: no offender attached",
			payload:     echoReq(false, 2),
			oob:         v4err(extErr(syscall.EHOSTUNREACH, eeOriginICMP, 3, 1, 0, nil)),
			dst:         dst4,
			expected:    want{kind: Unreachable, typ: 3, code: 1, errno: syscall.EHOSTUNREACH, seq: 2, hasSeq: true},
		},
		{
			description: "negative: truncated sock_extended_err",
			payload:     echoReq(false, 1),
			oob:         v4err(extErr(syscall.EHOSTUNREACH, eeOriginICMP, 3, 1, 0, nil)[:sizeofSockExtendedErr-1]),
			dst:         dst4,
			expected:    want{err: true},
		},
		{
			description: "negative: truncated offender sockaddr",
			payload:     echoReq(false, 1),
			oob:         v4err(extErr(syscall.EHOSTUNREACH, eeOriginICMP, 3, 1, 0, sin(rtr4)[:6])),
			dst:         dst4,
			expected:    want{err: true},
		},
		{
			description: "negative: original packet shorter than 8 bytes",
			payload:     echoReq(false, 1)[:7],
			oob:         v4err(extErr(syscall.EHOSTUNREACH, eeOriginICMP, 3, 1, 0, sin(rtr4))),
			dst:         dst4,
			expected:    want{err: true},
		},
		{
			description: "negative: no IP_RECVERR control message",
			payload:     echoReq(false, 1),
			oob:         ttlCmsg,
			dst:         dst4,
			expected:    want{err: true},
		},
		{
			description: "negative: unknown error origin",
			payload:     echoReq(false, 1),
			oob:         v4err(extErr(syscall.EHOSTUNREACH, 99, 3, 1, 0, sin(rtr4))),
			dst:         dst4,
			expected:    want{err: true},
		},
		{
			description: "negative: unhandled ICMP type (redirect)",
			payload:     echoReq(false, 1),
			oob:         v4err(extErr(0, eeOriginICMP, 5, 0, 0, sin(rtr4))),
			dst:         dst4,
			expected:    want{err: true},
		},
		{
			description: "negative: empty control data",
			payload:     echoReq(false, 1),
			oob:         nil,
			dst:         dst4,
			expected:    want{err: true},
		},
		{
			description: "corner: IPv6 offender on an IPv4 error",
			payload:     echoReq(false, 1),
			oob:         v4err(extErr(syscall.EHOSTUNREACH, eeOriginICMP, 3, 1, 0, sin6(rtr6))),
			dst:         dst4,
			expected:    want{err: true},
		},
		{
			description: "corner: ICMPv4 origin on an IPv6 socket",
			payload:     echoReq(true, 1),
			oob:         v6err(extErr(syscall.EHOSTUNREACH, eeOriginICMP, 3, 1, 0, sin6(rtr6))),
			dst:         dst6,
			expected:    want{err: true},
		},
		{
			description: "corner: RECVERR after another control message",
			payload:     echoReq(false, 11),
			oob:         append(append([]byte{}, ttlCmsg...), v4err(extErr(syscall.EHOSTUNREACH, eeOriginICMP, 11, 0, 0, sin(rtr4)))...),
			dst:         dst4,
			expected:    want{kind: TimeExceeded, typ: 11, from: rtr4, errno: syscall.EHOSTUNREACH, seq: 11, hasSeq: true},
		},
		{
			description: "corner: IPv6 RECVERR after the hop-limit and pktinfo messages (as the kernel sends it)",
			payload:     echoReq(true, 12),
			oob: concat(
				cmsgBytes(unix.SOL_IPV6, unix.IPV6_PKTINFO, make([]byte, unix.SizeofInet6Pktinfo)),
				cmsgBytes(unix.SOL_IPV6, unix.IPV6_HOPLIMIT, []byte{63, 0, 0, 0}),
				v6err(extErr(syscall.EHOSTUNREACH, eeOriginICMP6, 3, 0, 0, sin6(rtr6))),
			),
			dst:      dst6,
			expected: want{kind: TimeExceeded, typ: 3, from: rtr6, errno: syscall.EHOSTUNREACH, seq: 12, hasSeq: true},
		},
		{
			description: "corner: original packet is not an echo request",
			payload:     append([]byte{0}, echoReq(false, 1)[1:]...), // type 0 = echo reply
			oob:         v4err(extErr(syscall.EHOSTUNREACH, eeOriginICMP, 3, 1, 0, sin(rtr4))),
			dst:         dst4,
			expected:    want{err: true},
		},
		{
			description: "corner: IPv4-mapped destination is unmapped",
			payload:     echoReq(false, 1),
			oob:         v4err(extErr(syscall.EHOSTUNREACH, eeOriginICMP, 3, 1, 0, sin(rtr4))),
			dst:         netip.MustParseAddr("::ffff:8.8.8.8"),
			expected:    want{kind: Unreachable, typ: 3, code: 1, from: rtr4, errno: syscall.EHOSTUNREACH, seq: 1, hasSeq: true},
		},
	}

	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			ev, err := parseErrQueueMsg(tc.payload, tc.oob, tc.dst)
			ex := tc.expected
			if ex.err {
				if err == nil {
					t.Fatalf("parse = %+v, want error", ev)
				}
				return
			}
			if err != nil {
				t.Fatalf("parse error: %v", err)
			}
			var from netip.Addr
			if ex.from != "" {
				from = netip.MustParseAddr(ex.from)
			}
			got := ev.err
			if got.Kind != ex.kind || got.Type != ex.typ || got.Code != ex.code || got.MTU != ex.mtu || got.From != from || got.Errno != ex.errno {
				t.Errorf("ICMPError = %+v, want kind=%s type=%d code=%d mtu=%d from=%v errno=%v",
					got, ex.kind, ex.typ, ex.code, ex.mtu, from, ex.errno)
			}
			if ev.seq != ex.seq || ev.hasSeq != ex.hasSeq {
				t.Errorf("seq/hasSeq = %d/%v, want %d/%v", ev.seq, ev.hasSeq, ex.seq, ex.hasSeq)
			}
			if ev.nonce != ex.nonce || ev.hasNonce != ex.hasNonce {
				t.Errorf("nonce/hasNonce = %#x/%v, want %#x/%v", ev.nonce, ev.hasNonce, ex.nonce, ex.hasNonce)
			}
			if ev.dst != tc.dst.Unmap() {
				t.Errorf("dst = %v, want %v", ev.dst, tc.dst.Unmap())
			}
		})
	}
}

// concat joins control messages into one oob buffer.
func concat(parts ...[]byte) []byte {
	var b []byte
	for _, p := range parts {
		b = append(b, p...)
	}
	return b
}

// TestErrQueueOOBSize checks that the error-queue read's control buffer holds
// every control-message set the kernel attaches, so IP(V6)_RECVERR (always
// last) is never truncated away. The old size held only RECVERR, which lost
// every ICMPv6 error (found by checks.vm-topology).
func TestErrQueueOOBSize(t *testing.T) {
	recverr6 := unix.CmsgSpace(sizeofSockExtendedErr + unix.SizeofSockaddrInet6)
	recverr4 := unix.CmsgSpace(sizeofSockExtendedErr + unix.SizeofSockaddrInet4)
	hop := unix.CmsgSpace(4)
	pktinfo6 := unix.CmsgSpace(unix.SizeofInet6Pktinfo)
	oldSize := recverr6

	tests := []struct {
		description string
		bufSize     int
		need        int
		expected    bool // fits
	}{
		{"positive: IPv4 ICMP error: IP_TTL then IP_RECVERR", errQueueOOBSize, hop + recverr4, true},
		{"positive: IPv6 ICMP error: IPV6_HOPLIMIT then IPV6_RECVERR", errQueueOOBSize, hop + recverr6, true},
		{"boundary: IPv6 ICMP error with pktinfo too: the largest set", errQueueOOBSize, pktinfo6 + hop + recverr6, true},
		{"corner: local error: IPV6_RECVERR alone", errQueueOOBSize, recverr6, true},
		{"corner: IPv6 ICMP error with the receive timestamp first", errQueueOOBSize, unix.CmsgSpace(sizeofTimespec64) + pktinfo6 + hop + recverr6, true},
		{"negative: the size before timestamps truncates a stamped IPv6 error", errQueueOOBSize - unix.CmsgSpace(sizeofTimespec64), unix.CmsgSpace(sizeofTimespec64) + pktinfo6 + hop + recverr6, false},
		{"negative: the old RECVERR-only size truncates an IPv6 ICMP error", oldSize, hop + recverr6, false},
		// The kernel cut IPv4's RECVERR just after the offender address in
		// sockaddr_in, so it still parsed; sockaddr_in6's address is past the
		// cut. That is why only IPv6 lost its errors.
		{"negative: the old size truncated IPv4 TTL + RECVERR too", oldSize, hop + recverr4, false},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			if got := tc.need <= tc.bufSize; got != tc.expected {
				t.Errorf("%d bytes needed in a %d-byte buffer: fits = %v, want %v", tc.need, tc.bufSize, got, tc.expected)
			}
		})
	}
}

// FuzzParseErrQueueMsg checks the error-queue parser never panics on arbitrary
// kernel input, and that a parsed event is self-consistent: a nil error means
// a known Kind, an MTU only on PacketTooBig/LocalError, an IPv4 offender
// for ICMPv4 errors, and a sequence only when the payload holds one.
func FuzzParseErrQueueMsg(f *testing.F) {
	dst4 := netip.MustParseAddr("192.0.2.1")
	dst6 := netip.MustParseAddr("2001:db8::1")
	add := func(payload, oob []byte, v6 bool) { f.Add(payload, oob, v6) }
	add(echoReq(false, 7), cmsgBytes(unix.SOL_IP, unix.IP_RECVERR,
		extErr(syscall.EMSGSIZE, eeOriginICMP, 3, 4, 1400, sin("192.0.2.254"))), false)
	add(echoReq(false, 0), cmsgBytes(unix.SOL_IP, unix.IP_RECVERR,
		extErr(syscall.EHOSTUNREACH, eeOriginICMP, 11, 0, 0, sin("192.0.2.254"))), false)
	add(nil, cmsgBytes(unix.SOL_IP, unix.IP_RECVERR,
		extErr(syscall.EMSGSIZE, eeOriginLocal, 0, 0, 1500, unspec())), false)
	add(echoReq(true, 65535), cmsgBytes(unix.SOL_IPV6, unix.IPV6_RECVERR,
		extErr(syscall.EMSGSIZE, eeOriginICMP6, 2, 0, 1280, sin6("2001:db8::fe"))), true)
	add([]byte{}, []byte{}, false)
	add([]byte{8}, []byte{1, 2, 3}, true)

	f.Fuzz(func(t *testing.T, payload, oob []byte, v6 bool) {
		dst := dst4
		if v6 {
			dst = dst6
		}
		ev, err := parseErrQueueMsg(payload, oob, dst)
		if err != nil {
			return
		}
		switch ev.err.Kind {
		case Unreachable, TimeExceeded, ParameterProblem:
			if ev.err.MTU != 0 {
				t.Fatalf("kind %v with MTU %d, want 0", ev.err.Kind, ev.err.MTU)
			}
		case PacketTooBig, LocalError:
		default:
			t.Fatalf("parsed event has unknown kind %v", ev.err.Kind)
		}
		// ICMPv4 frag-needed (type 3) only arrives on an IPv4 socket, whose
		// offender must be IPv4 (ICMPv6 Packet Too Big is type 2).
		if ev.err.Kind == PacketTooBig && ev.err.Type == 3 && ev.err.From.Is6() {
			t.Fatalf("ICMPv4 frag-needed with IPv6 offender %v", ev.err.From)
		}
		if ev.hasSeq && len(payload) < 8 {
			t.Fatalf("hasSeq with a %d-byte payload", len(payload))
		}
	})
}

// TestErrQueueBufs covers the pooled buffers of an error-queue drain: a drain
// works on any socket, repeatedly, and a buffer that held one message does
// not leak it into the next.
func TestErrQueueBufs(t *testing.T) {
	udpSocket := func(t *testing.T) int {
		t.Helper()
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			t.Skipf("no UDP socket: %v", err)
		}
		return fd
	}
	dst := netip.MustParseAddr("192.0.2.1")
	longOOB := cmsgBytes(unix.SOL_IP, unix.IP_RECVERR, extErr(syscall.EMSGSIZE, eeOriginICMP, 3, 4, 1400, sin("192.0.2.254")))
	shortOOB := cmsgBytes(unix.SOL_IP, unix.IP_RECVERR, extErr(syscall.EMSGSIZE, eeOriginLocal, 0, 0, 1500, unspec()))

	type want struct {
		events int
		errno  syscall.Errno // 0 = no error
		same   bool          // the reused buffers parse like fresh ones
	}
	tests := []struct {
		description string
		run         func(t *testing.T) want
		expected    want
	}{
		{
			description: "positive: the pool hands out buffers of the read sizes",
			run: func(t *testing.T) want {
				bufs, ok := errQueuePool.Get().(*errQueueBufs)
				defer errQueuePool.Put(bufs)
				return want{same: ok && len(bufs.buf) == errQueueBufSize && len(bufs.oob) == errQueueOOBSize}
			},
			expected: want{same: true},
		},
		{
			description: "positive: two drains in a row of an empty error queue",
			run: func(t *testing.T) want {
				fd := udpSocket(t)
				defer func() { _ = unix.Close(fd) }()
				bufs := &errQueueBufs{oob: make([]byte, errQueueOOBSize)}
				var got want
				for range 2 {
					events, err := drainErrQueueFD(fd, bufs)
					got.events += len(events)
					if err != nil {
						got.errno, _ = errors.AsType[syscall.Errno](err)
					}
				}
				return got
			},
			expected: want{},
		},
		{
			description: "negative: draining a closed descriptor reports the error",
			run: func(t *testing.T) want {
				fd := udpSocket(t)
				if err := unix.Close(fd); err != nil {
					t.Fatalf("close: %v", err)
				}
				events, err := drainErrQueueFD(fd, &errQueueBufs{oob: make([]byte, errQueueOOBSize)})
				errno, _ := errors.AsType[syscall.Errno](err)
				return want{events: len(events), errno: errno}
			},
			expected: want{errno: syscall.EBADF},
		},
		{
			description: "corner: a shorter message in buffers that held a longer one",
			run: func(t *testing.T) want {
				bufs := &errQueueBufs{oob: make([]byte, errQueueOOBSize)}
				// The longer message: an ICMP error with its echo request.
				n := copy(bufs.buf[:], echoReq(false, 7))
				oobn := copy(bufs.oob, longOOB)
				first, err := parseErrQueueMsg(bufs.buf[:n], bufs.oob[:oobn], dst)
				if err != nil || !first.hasSeq {
					t.Fatalf("first message: %+v, %v", first, err)
				}
				// The shorter one, a local error with no packet, over the top.
				oobn = copy(bufs.oob, shortOOB)
				reused, rerr := parseErrQueueMsg(bufs.buf[:0], bufs.oob[:oobn], dst)
				fresh, ferr := parseErrQueueMsg(nil, shortOOB, dst)
				if rerr != nil || ferr != nil {
					t.Fatalf("second message: %v, %v", rerr, ferr)
				}
				return want{events: 1, same: reused == fresh && !reused.hasSeq && reused.err.Kind == LocalError}
			},
			expected: want{events: 1, same: true},
		},
		{
			description: "boundary: a message that fills the payload buffer exactly",
			run: func(t *testing.T) want {
				bufs := &errQueueBufs{oob: make([]byte, errQueueOOBSize)}
				full := append(echoReq(false, 9), make([]byte, errQueueBufSize)...)[:errQueueBufSize]
				n := copy(bufs.buf[:], full)
				oobn := copy(bufs.oob, longOOB)
				ev, err := parseErrQueueMsg(bufs.buf[:n], bufs.oob[:oobn], dst)
				return want{events: 1, same: err == nil && n == errQueueBufSize && ev.seq == 9}
			},
			expected: want{events: 1, same: true},
		},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			if got := tc.run(t); got != tc.expected {
				t.Errorf("got %+v, want %+v", got, tc.expected)
			}
		})
	}
}

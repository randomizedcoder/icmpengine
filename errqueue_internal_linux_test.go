//go:build linux

package icmpengine

import (
	"encoding/binary"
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
	off := 0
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
	}
	tests := []struct {
		description string
		payload     []byte
		oob         []byte
		dst         netip.Addr
		expected    want
	}{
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
			if ev.dst != tc.dst.Unmap() {
				t.Errorf("dst = %v, want %v", ev.dst, tc.dst.Unmap())
			}
		})
	}
}

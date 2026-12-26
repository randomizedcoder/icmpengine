//go:build linux

package icmpengine

// ICMP error reporting for non-privileged ICMP sockets on Linux. With
// IP_RECVERR / IPV6_RECVERR set, the kernel queues every ICMP error about a
// packet we sent (destination unreachable, time exceeded, fragmentation
// needed / packet too big) on the socket's error queue, and a pending error
// makes the next normal read fail, which is the receiver's cue to drain it.
// Each entry carries the original destination (msg_name), the original echo
// header (so the sequence number), and a sock_extended_err control message
// with the ICMP type/code, the reported MTU and the offending router.
//
// A local EMSGSIZE (packet larger than the interface MTU with DF set) is
// queued too, with the MTU but without the packet, and without waking readers;
// sendPacket drains the queue itself in that case.

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"syscall"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"
)

// sock_extended_err origins (linux/errqueue.h).
const (
	eeOriginLocal = unix.SO_EE_ORIGIN_LOCAL
	eeOriginICMP  = unix.SO_EE_ORIGIN_ICMP
	eeOriginICMP6 = unix.SO_EE_ORIGIN_ICMP6
)

// sizeofSockExtendedErr is sizeof(struct sock_extended_err).
const sizeofSockExtendedErr = 16

// errQueueBufSize bounds one error-queue read: the echo header is all we need
// but the kernel returns as much of the original packet as fits.
const errQueueBufSize = 128

// errQueueOOBSize bounds the control messages of one error-queue read. The
// kernel attaches IP(V6)_RECVERR last: for an ICMP-origin entry it first puts
// the socket's enabled receive options (IP_TTL / IPV6_HOPLIMIT, which
// enableErrQueue turns on, and possibly IPV6_PKTINFO). A buffer sized for
// RECVERR alone is truncated (MSG_CTRUNC). For IPv4 the cut fell just after
// the offender address, so entries still parsed; for IPv6 it removed the
// address, so every ICMPv6 error was dropped as unparseable. With receive
// timestamps on (enableTimestamps), the kernel stamps error-queue entries too,
// and that message comes first.
var errQueueOOBSize = unix.CmsgSpace(sizeofTimespec64) + unix.CmsgSpace(4) +
	unix.CmsgSpace(unix.SizeofInet6Pktinfo) + unix.CmsgSpace(sizeofSockExtendedErr+unix.SizeofSockaddrInet6)

// enableErrQueue turns on error-queue reporting (IP_RECVERR / IPV6_RECVERR)
// and reply TTL / hop-limit control messages on the socket.
func enableErrQueue(sock *icmp.PacketConn, p protocol) error {
	rc, err := socketRawConn(sock, p)
	if err != nil {
		return err
	}
	var opErr error
	if cerr := rc.Control(func(fd uintptr) {
		if p == proto4 {
			opErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_RECVERR, 1)
		} else {
			opErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_RECVERR, 1)
		}
	}); cerr != nil {
		return fmt.Errorf("icmpengine: accessing socket for recverr: %w", cerr)
	}
	if opErr != nil {
		return fmt.Errorf("icmpengine: enabling recverr: %w", opErr)
	}
	if p == proto4 {
		err = sock.IPv4PacketConn().SetControlMessage(ipv4.FlagTTL, true)
	} else {
		err = sock.IPv6PacketConn().SetControlMessage(ipv6.FlagHopLimit, true)
	}
	if err != nil {
		return fmt.Errorf("icmpengine: enabling hop-limit control messages: %w", err)
	}
	return nil
}

// errQueueBufs is the pair of buffers one error-queue read needs. The parsed
// events copy what they keep, so the buffers can be reused straight away.
type errQueueBufs struct {
	oob []byte
	buf [errQueueBufSize]byte
}

var errQueuePool = sync.Pool{
	New: func() any { return &errQueueBufs{oob: make([]byte, errQueueOOBSize)} },
}

// readErrQueue drains the socket's error queue without blocking and returns
// the parsed entries. Unparseable entries are skipped.
func (s icmpSocket) readErrQueue() ([]icmpErrorEvent, error) {
	rc, err := socketRawConn(s.c, s.p)
	if err != nil {
		return nil, err
	}
	bufs, _ := errQueuePool.Get().(*errQueueBufs)
	defer errQueuePool.Put(bufs)
	var (
		events  []icmpErrorEvent
		readErr error
	)
	if cerr := rc.Control(func(fd uintptr) { events, readErr = drainErrQueueFD(int(fd), bufs) }); cerr != nil {
		return events, cerr
	}
	return events, readErr
}

// drainErrQueueFD reads fd's error queue until it is empty, using bufs for
// every read.
func drainErrQueueFD(fd int, bufs *errQueueBufs) (events []icmpErrorEvent, err error) {
	buf, oob := bufs.buf[:], bufs.oob
	for {
		n, oobn, _, from, rerr := unix.Recvmsg(fd, buf, oob, unix.MSG_ERRQUEUE|unix.MSG_DONTWAIT)
		if rerr != nil {
			if errors.Is(rerr, unix.EAGAIN) {
				return events, nil
			}
			return events, rerr
		}
		ev, perr := parseErrQueueMsg(buf[:n], oob[:oobn], sockaddrAddr(from)) // bce:ok recvmsg's return values
		if perr != nil {
			continue
		}
		events = append(events, ev)
	}
}

// sockaddrAddr converts a unix.Sockaddr to a netip.Addr (zero if unknown).
func sockaddrAddr(sa unix.Sockaddr) netip.Addr {
	switch a := sa.(type) {
	case *unix.SockaddrInet4:
		return netip.AddrFrom4(a.Addr)
	case *unix.SockaddrInet6:
		return netip.AddrFrom16(a.Addr)
	default:
		return netip.Addr{}
	}
}

// parseErrQueueMsg parses one error-queue message: payload is the start of the
// original packet (the echo request), oob the control messages, dst the
// original destination from msg_name.
func parseErrQueueMsg(payload, oob []byte, dst netip.Addr) (icmpErrorEvent, error) {
	msgs, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return icmpErrorEvent{}, fmt.Errorf("parsing control messages: %w", err)
	}
	for _, m := range msgs {
		var v6 bool
		switch {
		case m.Header.Level == unix.SOL_IP && m.Header.Type == unix.IP_RECVERR:
		case m.Header.Level == unix.SOL_IPV6 && m.Header.Type == unix.IPV6_RECVERR:
			v6 = true
		default:
			continue
		}
		return parseExtendedErr(m.Data, payload, dst, v6)
	}
	return icmpErrorEvent{}, errors.New("no IP_RECVERR control message")
}

// parseExtendedErr decodes a sock_extended_err (plus the offender sockaddr
// that follows it) and the original echo header.
func parseExtendedErr(data, payload []byte, dst netip.Addr, v6 bool) (icmpErrorEvent, error) {
	if len(data) < sizeofSockExtendedErr {
		return icmpErrorEvent{}, fmt.Errorf("sock_extended_err too short: %d bytes", len(data))
	}
	ne := binary.NativeEndian
	errno := syscall.Errno(ne.Uint32(data[0:4]))
	origin, typ, code := data[4], data[5], data[6]
	info := ne.Uint32(data[8:12])

	from, err := parseOffender(data[sizeofSockExtendedErr:], v6)
	if err != nil {
		return icmpErrorEvent{}, err
	}

	ev := icmpErrorEvent{dst: dst.Unmap()}
	ev.err = ICMPError{From: from, Errno: errno}
	switch origin {
	case eeOriginLocal:
		ev.err.Kind = LocalError
		if errno == syscall.EMSGSIZE {
			ev.err.MTU = int(info)
		}
	case eeOriginICMP:
		if v6 {
			return icmpErrorEvent{}, errors.New("ICMPv4 origin on an IPv6 socket")
		}
		ev.err.Type, ev.err.Code = typ, code
		switch {
		case typ == 3 && code == 4: // fragmentation needed and DF set
			ev.err.Kind, ev.err.MTU = PacketTooBig, int(info)
		case typ == 3:
			ev.err.Kind = Unreachable
		case typ == 11:
			ev.err.Kind = TimeExceeded
		case typ == 12:
			ev.err.Kind = ParameterProblem
		default:
			return icmpErrorEvent{}, fmt.Errorf("unhandled ICMP type %d", typ)
		}
	case eeOriginICMP6:
		if !v6 {
			return icmpErrorEvent{}, errors.New("ICMPv6 origin on an IPv4 socket")
		}
		ev.err.Type, ev.err.Code = typ, code
		switch typ {
		case 1:
			ev.err.Kind = Unreachable
		case 2:
			ev.err.Kind, ev.err.MTU = PacketTooBig, int(info)
		case 3:
			ev.err.Kind = TimeExceeded
		case 4:
			ev.err.Kind = ParameterProblem
		default:
			return icmpErrorEvent{}, fmt.Errorf("unhandled ICMPv6 type %d", typ)
		}
	default:
		return icmpErrorEvent{}, fmt.Errorf("unknown error origin %d", origin)
	}

	if origin == eeOriginLocal && len(payload) == 0 {
		return ev, nil // local errors carry no packet
	}
	seq, err := echoRequestSeq(payload, v6)
	if err != nil {
		return icmpErrorEvent{}, err
	}
	ev.seq, ev.hasSeq = seq, true
	if len(payload) >= echoHeaderLen+nonceLen {
		ev.nonce, ev.hasNonce = binary.BigEndian.Uint64(payload[echoHeaderLen:]), true
	}
	return ev, nil
}

// parseOffender decodes the sockaddr that follows sock_extended_err: the
// address that sent the ICMP error, or AF_UNSPEC (zero Addr) for local errors.
func parseOffender(b []byte, v6 bool) (netip.Addr, error) {
	if len(b) < 2 {
		return netip.Addr{}, nil // no offender attached
	}
	family := binary.NativeEndian.Uint16(b[0:2])
	switch family {
	case unix.AF_UNSPEC:
		return netip.Addr{}, nil
	case unix.AF_INET:
		if v6 {
			return netip.Addr{}, errors.New("IPv4 offender on an IPv6 socket")
		}
		if len(b) < 8 {
			return netip.Addr{}, errors.New("offender sockaddr_in too short")
		}
		return netip.AddrFrom4([4]byte(b[4:8])), nil
	case unix.AF_INET6:
		if !v6 {
			return netip.Addr{}, errors.New("IPv6 offender on an IPv4 socket")
		}
		if len(b) < 24 {
			return netip.Addr{}, errors.New("offender sockaddr_in6 too short")
		}
		return netip.AddrFrom16([16]byte(b[8:24])), nil
	default:
		return netip.Addr{}, fmt.Errorf("unknown offender family %d", family)
	}
}

// echoRequestSeq returns the sequence number from the original echo request
// header returned with the error.
func echoRequestSeq(b []byte, v6 bool) (sequence, error) {
	if len(b) < 8 {
		return 0, fmt.Errorf("original packet too short: %d bytes", len(b))
	}
	want := byte(8) // ICMP echo request
	if v6 {
		want = 128 // ICMPv6 echo request
	}
	if b[0] != want {
		return 0, fmt.Errorf("original packet is ICMP type %d, not an echo request", b[0])
	}
	return sequence(binary.BigEndian.Uint16(b[6:8])), nil
}

//go:build linux

package icmpengine

// Kernel receive timestamps. With SO_TIMESTAMPNS set, the kernel stamps each
// packet when the network stack takes it from the NIC, before it waits in the
// socket's receive queue, and hands the stamp over as a control message. A
// reply's RTT is then the time to that stamp rather than to when a receiver
// got round to reading it, which under load can be milliseconds later.

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/net/icmp"
	"golang.org/x/sys/unix"
)

// sizeofTimespec64 is sizeof(struct __kernel_timespec): two 64-bit fields.
const sizeofTimespec64 = 16

// rxOOBSize bounds the control messages of one reply: the TTL / hop limit
// and the receive timestamp.
var rxOOBSize = unix.CmsgSpace(4) + unix.CmsgSpace(sizeofTimespec64)

// enableTimestamps asks the kernel to stamp received packets
// (SO_TIMESTAMPNS_NEW, or SO_TIMESTAMPNS on kernels before 5.1).
func enableTimestamps(sock *icmp.PacketConn, p protocol) error {
	rc, err := socketRawConn(sock, p)
	if err != nil {
		return err
	}
	var opErr error
	if cerr := rc.Control(func(fd uintptr) {
		opErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_TIMESTAMPNS_NEW, 1)
		if errors.Is(opErr, unix.ENOPROTOOPT) {
			opErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_TIMESTAMPNS, 1)
		}
	}); cerr != nil {
		return fmt.Errorf("icmpengine: accessing socket for timestamps: %w", cerr)
	}
	if opErr != nil {
		return fmt.Errorf("icmpengine: enabling receive timestamps: %w", opErr)
	}
	return nil
}

// The values of SO_MEMINFO that are used, and how many there are; see
// include/uapi/linux/sock_diag.h.
const (
	memInfoRmemAlloc = 0
	memInfoRcvBuf    = 1
	memInfoDrops     = 8
	memInfoVars      = 9
)

// socketBufferReader returns a bufferReader that asks the kernel (SO_MEMINFO, since
// Linux 4.12). A look allocates nothing.
func socketBufferReader(sock *icmp.PacketConn, p protocol) bufferReader {
	rc, err := socketRawConn(sock, p)
	if err != nil {
		return func() (bufferState, bool) { return bufferState{}, false }
	}
	var (
		mem [memInfoVars]uint32
		ok  bool
	)
	ask := func(fd uintptr) {
		n := uint32(unsafe.Sizeof(mem))
		_, _, errno := unix.Syscall6(unix.SYS_GETSOCKOPT, fd, unix.SOL_SOCKET, unix.SO_MEMINFO, uintptr(unsafe.Pointer(&mem)), uintptr(unsafe.Pointer(&n)), 0) // #nosec G103 -- getsockopt has no wrapper for this option
		ok = errno == 0 && n == uint32(unsafe.Sizeof(mem))
	}
	return func() (bufferState, bool) {
		ok = false
		if err := rc.Control(ask); err != nil || !ok { // an error: the socket is closed
			return bufferState{}, false
		}
		return bufferState{used: mem[memInfoRmemAlloc], size: mem[memInfoRcvBuf], drops: mem[memInfoDrops]}, true
	}
}

// rxState is one receiver's read state: its own control buffer, the read
// callback (made once, so a read allocates no closure) and its results.
type rxState struct {
	rc    syscall.RawConn
	oob   []byte
	zones map[uint32]string // IPv6 interface index -> name, filled on use
	read  func(fd uintptr) bool
	batch *rxBatch // nil to read one datagram at a time

	buf     []byte
	n, oobn int
	from    unix.Sockaddr
	err     error
}

// newReceiverSocket returns the socket one receiver reads from, with its own
// read state, reading up to batch datagrams per system call if batch is above
// 1. If the socket has no raw access it reads through x/net instead.
func newReceiverSocket(p protocol, c *icmp.PacketConn, batch int) icmpSocket {
	rc, err := socketRawConn(c, p)
	if err != nil {
		return icmpSocket{p: p, c: c}
	}
	rx := &rxState{rc: rc, oob: make([]byte, rxOOBSize)}
	rx.read = func(fd uintptr) bool {
		for {
			rx.n, rx.oobn, _, rx.from, rx.err = unix.Recvmsg(int(fd), rx.buf, rx.oob, unix.MSG_DONTWAIT)
			if rx.err != unix.EINTR {
				// EAGAIN: nothing queued; the poller waits for the next.
				return rx.err != unix.EAGAIN
			}
		}
	}
	if batch > 1 {
		rx.batch = newRxBatch(batch)
	}
	return icmpSocket{p: p, c: c, rx: rx}
}

// readMsg implements socketReader. It reads with recvmsg, which honours the
// socket's read deadline through the runtime poller, and parses the TTL /
// hop limit and the kernel receive time itself.
func (s icmpSocket) readMsg(b []byte) (int, rxMeta, net.Addr, error) {
	rx := s.rx
	if rx == nil {
		return s.readMsgNet(b)
	}
	rx.buf = b
	err := rx.rc.Read(rx.read)
	rx.buf = nil
	if err == nil {
		err = rx.err
	}
	if err != nil {
		return 0, rxMeta{hopLimit: -1}, nil, err
	}
	var meta rxMeta
	meta.hopLimit, meta.kernel = parseRxCmsgs(rx.oob[:rx.oobn]) // bce:ok oobn is recvmsg's return value
	var addr netip.Addr
	switch sa := rx.from.(type) {
	case *unix.SockaddrInet4:
		addr = netip.AddrFrom4(sa.Addr)
	case *unix.SockaddrInet6:
		addr = netip.AddrFrom16(sa.Addr).Unmap()
		if sa.ZoneId != 0 && addr.Is6() {
			addr = addr.WithZone(rx.zone(sa.ZoneId))
		}
	default:
		return rx.n, meta, nil, nil
	}
	return rx.n, meta, sockPeer{addr: addr}, nil
}

// zone returns the name of interface index, as net names zones: the index in
// decimal if the interface is unknown.
func (rx *rxState) zone(index uint32) string {
	if name, ok := rx.zones[index]; ok {
		return name
	}
	name := strconv.FormatUint(uint64(index), 10)
	if ifi, err := net.InterfaceByIndex(int(index)); err == nil {
		name = ifi.Name
	}
	if rx.zones == nil {
		rx.zones = make(map[uint32]string)
	}
	rx.zones[index] = name
	return name
}

// parseRxCmsgs returns the TTL / hop limit (-1 if absent) and the kernel
// receive time (zero if absent) from a reply's control messages. It does not
// allocate. Unknown messages are skipped; a malformed one ends the walk.
func parseRxCmsgs(oob []byte) (hopLimit int, kernel time.Time) {
	hopLimit = -1
	ne := binary.NativeEndian
	for len(oob) >= unix.SizeofCmsghdr {
		h, data, rest, err := unix.ParseOneSocketControlMessage(oob)
		if err != nil {
			break
		}
		switch {
		case h.Level == unix.IPPROTO_IP && h.Type == unix.IP_TTL,
			h.Level == unix.IPPROTO_IPV6 && h.Type == unix.IPV6_HOPLIMIT:
			if len(data) >= 4 {
				hopLimit = int(int32(ne.Uint32(data))) //nolint:gosec // a C int
			}
		case h.Level == unix.SOL_SOCKET && (h.Type == unix.SO_TIMESTAMPNS_NEW || h.Type == unix.SO_TIMESTAMPNS_OLD):
			// SO_TIMESTAMPNS_OLD is a struct timespec: 16 bytes on 64-bit
			// systems, which is all that is read; on 32-bit ones it is 8 and
			// skipped, and the read time is used.
			if len(data) >= sizeofTimespec64 {
				kernel = time.Unix(int64(ne.Uint64(data)), int64(ne.Uint64(data[8:]))) //nolint:gosec // kernel time_t and nsec
			}
		}
		oob = rest
	}
	return hopLimit, kernel
}

// mmsghdr is struct mmsghdr: a msghdr and the length recvmmsg received.
type mmsghdr struct {
	hdr unix.Msghdr
	n   uint32
}

// rxBatch is one receiver's recvmmsg state: a header, buffer, address and
// control buffer per slot, all allocated once, and the decoded messages.
type rxBatch struct {
	hdrs  []mmsghdr
	iovs  []unix.Iovec
	names []unix.RawSockaddrInet6 // large enough for either family
	oob   []byte                  // rxOOBSize per slot
	bufs  []byte                  // receiveBufferMax per slot
	msgs  []rxMsg
	read  func(fd uintptr) bool // made once, so a read allocates no closure
	used  int                   // slots the last read filled, to reset
	n     int
	err   error
}

// newRxBatch returns batch state of size slots.
func newRxBatch(size int) *rxBatch {
	b := &rxBatch{
		hdrs:  make([]mmsghdr, size),
		iovs:  make([]unix.Iovec, size),
		names: make([]unix.RawSockaddrInet6, size),
		oob:   make([]byte, size*rxOOBSize),
		bufs:  make([]byte, size*receiveBufferMax),
		msgs:  make([]rxMsg, size),
	}
	for i := range b.hdrs {
		b.iovs[i].Base = &b.bufs[i*receiveBufferMax]
		b.iovs[i].SetLen(receiveBufferMax)
		h := &b.hdrs[i].hdr
		h.Name = (*byte)(unsafe.Pointer(&b.names[i])) // #nosec G103 -- msghdr wants a byte pointer
		h.Iov = &b.iovs[i]
		h.SetIovlen(1)
		h.Control = &b.oob[i*rxOOBSize]
	}
	b.used = size
	b.read = func(fd uintptr) bool {
		// The kernel shortens these to what it wrote: give each slot its
		// full size back.
		for i := range b.used {
			h := &b.hdrs[i].hdr
			h.Namelen = unix.SizeofSockaddrInet6
			h.SetControllen(rxOOBSize)
			h.Flags = 0
		}
		b.used = 0
		for {
			r, _, errno := unix.Syscall6(unix.SYS_RECVMMSG, fd, uintptr(unsafe.Pointer(&b.hdrs[0])), uintptr(len(b.hdrs)), unix.MSG_DONTWAIT, 0, 0) // #nosec G103 -- recvmmsg has no wrapper; b.hdrs outlives the call
			switch errno {
			case 0:
				b.n, b.err, b.used = int(r), nil, int(r)
				return true
			case unix.EINTR:
				continue
			case unix.EAGAIN:
				// Nothing queued: the poller waits for the next.
				return false
			default:
				b.n, b.err = 0, errno
				return true
			}
		}
	}
	return b
}

// batchSize implements batchReader: the most messages readBatch returns, 0
// if this socket reads one at a time.
func (s icmpSocket) batchSize() int {
	if s.rx == nil || s.rx.batch == nil {
		return 0
	}
	return len(s.rx.batch.msgs)
}

// readBatch implements batchReader: it reads up to batchSize datagrams with
// one recvmmsg, honouring the read deadline like readMsg. The messages are
// valid until the next readBatch.
func (s icmpSocket) readBatch() ([]rxMsg, error) {
	b := s.rx.batch
	err := s.rx.rc.Read(b.read)
	if err == nil {
		err = b.err
	}
	if err != nil {
		return nil, err
	}
	return decodeBatch(b, s.rx.zone), nil
}

// decodeBatch decodes the b.n messages the last recvmmsg read. A message cut
// to the buffer (MSG_TRUNC) is kept as far as it was read; one with no
// usable source address gets an invalid addr.
func decodeBatch(b *rxBatch, zone func(uint32) string) []rxMsg {
	n := min(b.n, len(b.msgs))
	for i := range n {
		h := &b.hdrs[i]
		m := &b.msgs[i]
		at := i * receiveBufferMax
		m.b = b.bufs[at : at+min(int(h.n), receiveBufferMax)]
		oat := i * rxOOBSize
		m.meta.hopLimit, m.meta.kernel = parseRxCmsgs(b.oob[oat : oat+min(int(h.hdr.Controllen), rxOOBSize)])
		m.addr = rawSockaddrAddr(&b.names[i], h.hdr.Namelen, zone)
	}
	return b.msgs[:n]
}

// rawSockaddrAddr returns the address in sa, of length n as the kernel wrote
// it, unmapped and with its zone; an invalid Addr if it is neither family or
// too short.
func rawSockaddrAddr(sa *unix.RawSockaddrInet6, n uint32, zone func(uint32) string) netip.Addr {
	switch {
	case sa.Family == unix.AF_INET && n >= unix.SizeofSockaddrInet4:
		return netip.AddrFrom4((*unix.RawSockaddrInet4)(unsafe.Pointer(sa)).Addr) // #nosec G103 -- a sockaddr buffer, read as its family says
	case sa.Family == unix.AF_INET6 && n >= unix.SizeofSockaddrInet6:
		addr := netip.AddrFrom16(sa.Addr).Unmap()
		if sa.Scope_id != 0 && addr.Is6() {
			addr = addr.WithZone(zone(sa.Scope_id))
		}
		return addr
	}
	return netip.Addr{}
}

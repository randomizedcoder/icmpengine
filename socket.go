package icmpengine

import (
	"net"
	"net/netip"
	"time"

	"golang.org/x/net/icmp"
)

// rxMeta is what the kernel says about a received datagram besides its bytes.
type rxMeta struct {
	// hopLimit is the reply's IPv4 TTL / IPv6 hop limit, -1 if unknown.
	hopLimit int
	// kernel is when the kernel took the packet off the NIC
	// (SO_TIMESTAMPNS), before it waited in the socket's queue; zero if not
	// stamped. It is wall-clock time with no monotonic reading.
	kernel time.Time
}

// socketReader is what a receiver needs from a socket. icmpSocket implements
// it over a real *icmp.PacketConn; tests substitute a scripted fake.
type socketReader interface {
	SetReadDeadline(t time.Time) error
	// readMsg reads one datagram and what the kernel reports with it.
	readMsg(b []byte) (n int, meta rxMeta, peer net.Addr, err error)
	// readErrQueue drains queued ICMP errors without blocking.
	readErrQueue() ([]icmpErrorEvent, error)
}

// rxMsg is one datagram of a batch: its bytes, what the kernel reports with
// it, and its source address (invalid if unusable).
type rxMsg struct {
	b    []byte
	meta rxMeta
	addr netip.Addr
}

// batchReader is a socketReader that can also read several datagrams in one
// system call (recvmmsg).
type batchReader interface {
	// batchSize is the most messages readBatch returns; 0 if it cannot.
	batchSize() int
	// readBatch reads at least one datagram, waiting until the read
	// deadline. The messages are valid until the next call.
	readBatch() ([]rxMsg, error)
}

// icmpSocket adapts an *icmp.PacketConn of one protocol to socketReader.
type icmpSocket struct {
	p protocol
	c *icmp.PacketConn
	// rx is one receiver's own read state (see newReceiverSocket); nil
	// where there is none, and readMsg then reads through x/net.
	rx *rxState
}

var _ socketReader = icmpSocket{}

// SetReadDeadline implements socketReader.
func (s icmpSocket) SetReadDeadline(t time.Time) error { return s.c.SetReadDeadline(t) }

// readMsgNet reads one datagram through x/net, which reports the TTL /
// hop-limit control message enabled by enableErrQueue (where supported) but
// no receive time.
func (s icmpSocket) readMsgNet(b []byte) (int, rxMeta, net.Addr, error) {
	if s.p == proto4 {
		n, cm, peer, err := s.c.IPv4PacketConn().ReadFrom(b)
		if cm == nil {
			return n, rxMeta{hopLimit: -1}, peer, err
		}
		return n, rxMeta{hopLimit: cm.TTL}, peer, err
	}
	n, cm, peer, err := s.c.IPv6PacketConn().ReadFrom(b)
	if cm == nil {
		return n, rxMeta{hopLimit: -1}, peer, err
	}
	return n, rxMeta{hopLimit: cm.HopLimit}, peer, err
}

// sockPeer is a reply's source address as read straight from the socket.
type sockPeer struct{ addr netip.Addr }

var _ net.Addr = sockPeer{}

// Network implements net.Addr.
func (sockPeer) Network() string { return "icmp" }

// String implements net.Addr.
func (p sockPeer) String() string { return p.addr.String() }

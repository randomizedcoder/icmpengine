package icmpengine

import (
	"net"
	"time"

	"golang.org/x/net/icmp"
)

// socketReader is what a receiver needs from a socket. icmpSocket implements
// it over a real *icmp.PacketConn; tests substitute a scripted fake.
type socketReader interface {
	SetReadDeadline(t time.Time) error
	// readMsg reads one datagram, returning the reply's IPv4 TTL / IPv6 hop
	// limit (-1 if unknown).
	readMsg(b []byte) (n int, hopLimit int, peer net.Addr, err error)
	// readErrQueue drains queued ICMP errors without blocking.
	readErrQueue() ([]icmpErrorEvent, error)
}

// icmpSocket adapts an *icmp.PacketConn of one protocol to socketReader.
type icmpSocket struct {
	p protocol
	c *icmp.PacketConn
}

var _ socketReader = icmpSocket{}

// SetReadDeadline implements socketReader.
func (s icmpSocket) SetReadDeadline(t time.Time) error { return s.c.SetReadDeadline(t) }

// readMsg implements socketReader, reading the TTL / hop-limit control
// message enabled by enableErrQueue (where supported).
func (s icmpSocket) readMsg(b []byte) (int, int, net.Addr, error) {
	if s.p == proto4 {
		n, cm, peer, err := s.c.IPv4PacketConn().ReadFrom(b)
		if cm == nil {
			return n, -1, peer, err
		}
		return n, cm.TTL, peer, err
	}
	n, cm, peer, err := s.c.IPv6PacketConn().ReadFrom(b)
	if cm == nil {
		return n, -1, peer, err
	}
	return n, cm.HopLimit, peer, err
}

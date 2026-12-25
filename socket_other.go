//go:build !linux

package icmpengine

import (
	"net"

	"golang.org/x/net/icmp"
)

// rxState is empty where replies are read through x/net.
type rxState struct{}

// enableTimestamps is a no-op where kernel receive timestamps are not read:
// replies are stamped when they are read.
func enableTimestamps(*icmp.PacketConn, protocol) error { return nil }

// socketBufferReader returns a bufferReader that knows nothing.
func socketBufferReader(*icmp.PacketConn, protocol) bufferReader {
	return func() (bufferState, bool) { return bufferState{}, false }
}

// newReceiverSocket returns the socket one receiver reads from.
// Batching (recvmmsg) is Linux only.
func newReceiverSocket(p protocol, c *icmp.PacketConn, _ int) icmpSocket {
	return icmpSocket{p: p, c: c}
}

// readMsg implements socketReader through x/net.
func (s icmpSocket) readMsg(b []byte) (int, rxMeta, net.Addr, error) { return s.readMsgNet(b) }

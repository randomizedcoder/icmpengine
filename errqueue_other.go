//go:build !linux

package icmpengine

import "golang.org/x/net/icmp"

// enableErrQueue is a no-op where the ICMP error queue is not supported: ICMP
// errors are not reported and the affected pings time out instead.
func enableErrQueue(*icmp.PacketConn, protocol) error { return nil }

// readErrQueue reports no errors where the error queue is not supported.
func (s icmpSocket) readErrQueue() ([]icmpErrorEvent, error) { return nil, nil }

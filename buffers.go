package icmpengine

import (
	"math"

	"golang.org/x/net/icmp"
)

// With fewer sockets, a load that comes in pulses can fill a receive buffer in a
// tenth of a second, and replies are lost. The standing queue does not see pulses,
// so the governor also looks at the buffers themselves; see governor and policy.

// bufferState is what the kernel says of a socket's receive buffer: the bytes in it,
// the most there can be, and how many packets it had no room for, which wraps.
type bufferState struct{ used, size, drops uint32 }

// bufferReader reads the state of one socket, and says whether that worked. It is for
// one goroutine at a time.
type bufferReader func() (bufferState, bool)

// newBufferReader makes the reader of a socket. Tests replace it.
var newBufferReader = socketBufferReader

// bufferGauge is a socket's reader, and the drops at the last look.
type bufferGauge struct {
	sock  *icmp.PacketConn
	index int // of the socket in its family
	read  bufferReader
	seen  bool
	drops uint32
}

// bufferGauges are those of an engine's open sockets. Only the governor uses them.
type bufferGauges []bufferGauge

// add makes the gauges that are missing. It must not run together with grow or
// closeSockets.
func (g *bufferGauges) add(e *Engine) {
	for _, p := range e.protocols {
		for i, sock := range e.sockets[p] {
			if sock == nil || g.has(sock) {
				continue
			}
			*g = append(*g, bufferGauge{sock: sock, index: i, read: newBufferReader(sock, p)})
		}
	}
}

func (g bufferGauges) has(sock *icmp.PacketConn) bool {
	for i := range g {
		if g[i].sock == sock {
			return true
		}
	}
	return false
}

// look returns how full the fullest buffer of the first n sockets of each family is,
// from 0 to 1, and how many packets those dropped since the last look. A buffer that
// dropped any was full, whatever is in it now. One that cannot be read counts as
// empty.
func (g bufferGauges) look(n int) (fill float64, dropped uint32) {
	for i := range g {
		b := &g[i]
		s, ok := b.read()
		if !ok || s.size == 0 {
			continue
		}
		drops := s.drops - b.drops // also right if it wrapped
		if !b.seen {
			drops = 0
		}
		b.seen, b.drops = true, s.drops
		if b.index >= n {
			continue // only late replies come to it
		}
		fill = max(fill, math.Min(float64(s.used)/float64(s.size), 1))
		if drops > 0 {
			fill = 1
			dropped += drops
		}
	}
	return fill, dropped
}

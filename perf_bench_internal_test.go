package icmpengine

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"
)

// sendEngine returns an engine that can register echo requests without
// sockets: its context is live, as after Start, and the expirer it starts is
// stopped when the test ends.
func sendEngine(tb testing.TB, opts ...Option) *Engine {
	tb.Helper()
	e, err := New(opts...)
	if err != nil {
		tb.Fatalf("New: %v", err)
	}
	e.ctx, e.cancel = context.WithCancel(context.Background())
	tb.Cleanup(func() {
		e.cancel()
		e.expirerWG.Wait()
	})
	return e
}

// BenchmarkEchoPacket measures building one echo request, as the send path
// does for every packet.
func BenchmarkEchoPacket(b *testing.B) {
	for _, proto := range []protocol{proto4, proto6} {
		for _, payload := range []int{0, 56, 1400} {
			b.Run(fmt.Sprintf("proto=%d/payload=%d", proto, payload), func(b *testing.B) {
				b.ReportAllocs()
				var n int
				pkt := newEchoPacket(1234, proto, payload)
				for i := 0; b.Loop(); i++ {
					n += len(pkt.wire(sequence(i), uint64(i))) //nolint:gosec // wrap is intended
				}
				_ = n
			})
		}
	}
}

// BenchmarkSendRegister measures what sendPacket costs before the write: the
// pending entry and its place in the expiry tracker. Each registration is
// removed again, as its reply would.
func BenchmarkSendRegister(b *testing.B) {
	addr := netip.MustParseAddr("192.0.2.1")
	for _, bk := range []Backend{BackendHeap, BackendBTree, BackendDaryHeap, BackendRadix, BackendPairing, BackendTimingWheel} {
		b.Run(bk.String(), func(b *testing.B) {
			e := sendEngine(b, WithExpiryBackend(bk))
			ps := pingSend{addr: addr, shard: e.shardFor(addr), proto: proto4, timeout: time.Hour, pending: make([]pending, 256)}
			b.ReportAllocs()
			for i := 0; b.Loop(); i++ {
				if st, _, err := e.sendPacket(&ps, i&0xff, true); st != sendOK || err != nil {
					b.Fatalf("sendPacket = %v, %v", st, err)
				}
				e.shards[0].mu.Lock()
				e.shards[0].queue.removeEntry(&ps.pending[i&0xff])
				e.shards[0].mu.Unlock()
			}
		})
	}
}

// BenchmarkHandleReply measures what one echo reply costs the receiver: the
// lookup of its ping and the hand-over to the waiting Ping. The setup (a queue
// push and a channel receive) is measured too.
func BenchmarkHandleReply(b *testing.B) {
	var (
		addr = netip.MustParseAddr("192.0.2.1")
		peer = &net.UDPAddr{IP: net.IP{192, 0, 2, 1}}
		now  = time.Unix(1_700_000_000, 500)
	)
	for _, payload := range []int{0, 56, 192} {
		b.Run(fmt.Sprintf("payload=%d", payload), func(b *testing.B) {
			reply := matchingReply(proto4, 7, payload)
			e, arm := replyEngine(b, addr, 7, payload, true)
			b.ReportAllocs()
			for b.Loop() {
				arm()
				e.handleReply(reply, 64, peer, now, proto4, 0)
			}
		})
	}
}

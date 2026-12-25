package icmpengine

import (
	"context"
	"encoding/binary"
	"fmt"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

// These benchmarks measure the tracker of outstanding requests as the engine
// uses it, lock included. BenchmarkTracker measures the backends on their own.
// See docs/tracker-sharding.md.

// benchAddr returns the i-th benchmark target.
func benchAddr(i int) netip.Addr {
	return netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}) //nolint:gosec // wrap is intended
}

// benchPing is what one Ping of the benchmark keeps: a packet without a nonce
// that is registered, answered and registered again.
type benchPing struct {
	ps    pingSend
	reply [echoHeaderLen]byte
	msg   [1]rxMsg
	sc    *batchScratch
}

func newBenchPing(addr netip.Addr) *benchPing {
	return &benchPing{
		ps: pingSend{
			addr: addr, proto: proto4, timeout: time.Hour, wire: echoHeaderLen,
			sink: newPingSink(),
		},
		sc: newBatchScratch(1),
	}
}

// register registers the next request, without writing it, and returns the
// reply to it.
func (p *benchPing) register(b testing.TB, e *Engine) rxMsg {
	if p.ps.shard == nil {
		p.ps.shard = e.shardFor(p.ps.addr)
	}
	binary.BigEndian.PutUint16(p.reply[6:], uint16(p.ps.base))
	if st, _, err := e.sendPacket(&p.ps, 0, true); st != sendOK || err != nil {
		b.Errorf("sendPacket = %v, %v", st, err)
	}
	p.ps.base++
	return rxMsg{b: p.reply[:], meta: rxMeta{hopLimit: 64}, addr: p.ps.addr}
}

// taken checks that the reply was matched, and takes the result.
func (p *benchPing) taken(b testing.TB) {
	select {
	case r := <-p.ps.sink.results:
		if r.outcome != resultSuccess {
			b.Errorf("a reply ended as %v", r)
		}
	default:
		b.Error("a reply was not matched")
	}
}

// roundTrip registers a request and matches its reply.
func (p *benchPing) roundTrip(b testing.TB, e *Engine) {
	p.msg[0] = p.register(b, e)
	e.handleBatch(p.msg[:], time.Now(), proto4, 0, p.sc)
	p.taken(b)
}

// BenchmarkHandleBatch measures matching a batch of replies, per reply. The
// requests they answer are registered with the clock stopped, 2,048 at a time.
// The targets are either all of one socket (of 4) or of all of them.
func BenchmarkHandleBatch(b *testing.B) {
	const sockets, requests = 4, 2048
	for _, mixed := range []bool{false, true} {
		from := "one"
		if mixed {
			from = "mixed"
		}
		for _, size := range []int{1, 8, 32} {
			b.Run(fmt.Sprintf("sockets=%s/batch=%d", from, size), func(b *testing.B) {
				e := sendEngine(b, WithSockets(sockets), WithFakeSuccess(true))
				var pings []*benchPing
				for i := 0; len(pings) < requests; i++ {
					if a := benchAddr(i); mixed || socketIndex(a, sockets) == 0 {
						pings = append(pings, newBenchPing(a))
					}
				}
				msgs := make([]rxMsg, requests)
				sc := newBatchScratch(size)
				b.ReportAllocs()
				b.ResetTimer()
				for done := 0; done < b.N; done += requests {
					b.StopTimer()
					for i, p := range pings {
						msgs[i] = p.register(b, e)
					}
					now := time.Now()
					b.StartTimer()
					for n := 0; n < requests; n += size {
						e.handleBatch(msgs[n:n+size], now, proto4, 0, sc)
					}
					b.StopTimer()
					for _, p := range pings {
						p.taken(b)
					}
					b.StartTimer()
				}
			})
		}
	}
}

// BenchmarkTrackerContention has every goroutine register a request to its own
// target and match the reply, over and over: the lock under load. Run it with
// -cpu 1,2,4,8.
func BenchmarkTrackerContention(b *testing.B) {
	for _, sockets := range []int{1, 2, 4, 8, 16, 64} {
		b.Run(fmt.Sprintf("sockets=%d", sockets), func(b *testing.B) {
			e := sendEngine(b, WithSockets(sockets), WithFakeSuccess(true))
			var next atomic.Int64
			b.ReportAllocs()
			b.SetParallelism(4)
			b.RunParallel(func(pb *testing.PB) {
				p := newBenchPing(benchAddr(int(next.Add(1))))
				for pb.Next() {
					p.roundTrip(b, e)
				}
			})
		})
	}
}

// BenchmarkPingShort measures a whole Ping of one packet that succeeds at
// once: what a Ping costs besides its packets.
func BenchmarkPingShort(b *testing.B) {
	newEngine := func(b *testing.B) *Engine {
		e, err := New(WithFakeSuccess(true))
		if err != nil {
			b.Fatalf("New: %v", err)
		}
		if err := e.Start(context.Background()); err != nil {
			b.Fatalf("Start: %v", err)
		}
		b.Cleanup(func() { _ = e.Close() })
		return e
	}
	ping := func(b *testing.B, e *Engine, addr netip.Addr) {
		if r, err := e.Ping(context.Background(), addr, 1, 0); err != nil || r.Successes != 1 {
			b.Errorf("Ping = %+v, %v", r, err)
		}
	}
	b.Run("sequential", func(b *testing.B) {
		e := newEngine(b)
		b.ReportAllocs()
		for b.Loop() {
			ping(b, e, benchAddr(1))
		}
	})
	b.Run("parallel", func(b *testing.B) {
		e := newEngine(b)
		var next atomic.Int64
		b.ReportAllocs()
		b.RunParallel(func(pb *testing.PB) {
			addr := benchAddr(int(next.Add(1)))
			for pb.Next() {
				ping(b, e, addr)
			}
		})
	})
}

// BenchmarkPing measures whole Pings of different lengths, whose packets succeed
// at once. Its bytes show what is allocated per packet.
func BenchmarkPing(b *testing.B) {
	for _, count := range []int{1, 10, 1000} {
		b.Run(fmt.Sprintf("count=%d", count), func(b *testing.B) {
			e, err := New(WithFakeSuccess(true))
			if err != nil {
				b.Fatalf("New: %v", err)
			}
			if err := e.Start(context.Background()); err != nil {
				b.Fatalf("Start: %v", err)
			}
			b.Cleanup(func() { _ = e.Close() })
			b.ReportAllocs()
			for b.Loop() {
				if r, err := e.Ping(context.Background(), benchAddr(1), count, 0); err != nil || r.Successes != count {
					b.Fatalf("Ping = %d successes, %v", r.Successes, err)
				}
			}
		})
	}
}

// BenchmarkExpirerWake measures registering a request while the expirer sleeps
// for another one: with a later expiry, which leaves it asleep, and with a
// sooner one, which wakes it.
func BenchmarkExpirerWake(b *testing.B) {
	const slept = 1000 * time.Hour
	for _, sooner := range []bool{false, true} {
		b.Run(fmt.Sprintf("sooner=%t", sooner), func(b *testing.B) {
			e := sendEngine(b, WithFakeSuccess(true))
			first := newBenchPing(benchAddr(0))
			first.ps.timeout = slept
			first.register(b, e)
			p := newBenchPing(benchAddr(1))
			p.ps.timeout = 2 * slept
			b.ReportAllocs()
			for i := 1; b.Loop(); i++ {
				if sooner {
					// Sooner than all before it, however late this one starts.
					p.ps.timeout = slept - time.Duration(i)*100*time.Microsecond
				}
				p.roundTrip(b, e)
			}
		})
	}
}

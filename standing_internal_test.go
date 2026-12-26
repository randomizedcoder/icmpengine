package icmpengine

import (
	"context"
	"net"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/net/icmp"
)

// TestStandingSample checks the standing queues that follow from the waits the
// shards counted, in synctest's time.
func TestStandingSample(t *testing.T) {
	const ms = time.Millisecond
	// play has so many packets waiting to be sent, and replies to be read, at
	// every millisecond of 250. They are counted in every shard in turn.
	play := func(send, reply func(at time.Duration) int) func(*Engine) {
		return func(e *Engine) {
			for i := range 250 {
				at := time.Duration(i) * ms
				s := e.shards[i%len(e.shards)]
				s.mu.Lock()
				slot := s.waits.at(time.Now())
				(&pingSend{sendWait: time.Duration(send(at)) * ms}).countWait(slot)
				slot.reply += time.Duration(reply(at)) * ms
				s.mu.Unlock()
				time.Sleep(ms)
			}
		}
	}
	always := func(n int) func(time.Duration) int { return func(time.Duration) int { return n } }
	// except has none in so many slots, not next to each other.
	except := func(empty, n int) func(time.Duration) int {
		return func(at time.Duration) int {
			if slot := int(at / slotTime); slot%5 == 0 && slot/5 < empty {
				return 0
			}
			return n
		}
	}
	bunches := func(at time.Duration) int {
		if at%(40*ms) < 8*ms {
			return 60
		}
		return 0
	}
	// engine has the real code send a packet every millisecond that waited for 20, and
	// read its reply a millisecond after that, in a batch or alone.
	engine := func(stamped, batch bool) func(*Engine) {
		return func(e *Engine) {
			p := newBenchPing(benchAddr(1))
			for range 250 {
				p.ps.sendWait = 20 * ms
				m := p.register(t, e)
				if stamped {
					m.meta.kernel = time.Now().Round(0)
				}
				time.Sleep(ms)
				if batch {
					e.handleBatch(e.shards[0], []rxMsg{m}, time.Now(), proto4, 0, p.sc)
				} else {
					e.handleReplyMsg(e.shards[0], m.b, m.meta, &net.UDPAddr{IP: m.addr.AsSlice()}, time.Now(), proto4, 0)
				}
				p.taken(t)
			}
		}
	}
	type result struct{ send, reply float64 } // per socket
	tests := []struct {
		description string
		sockets     int
		run         func(*Engine)
		expected    result
	}{
		{"positive: 20 packets waiting all the time", 1, play(always(20), always(0)), result{20, 0}},
		{"positive: 200 replies waiting all the time", 1, play(always(0), always(200)), result{0, 200}},
		{"positive: 20 packets over 2 sockets", 2, play(always(20), always(0)), result{10, 0}},
		{"negative: 60 wait for 8 ms of every 40, as in S1", 1, play(bunches, bunches), result{}},
		{"positive: packets and replies of the engine", 1, engine(true, true), result{20, 1}},
		{"positive: the same, replies one by one", 1, engine(true, false), result{20, 1}},
		{"negative: packets of the engine that nothing answers", 1, func(e *Engine) {
			for i := range 250 {
				p := newBenchPing(benchAddr(i))
				p.ps.sendWait = 20 * ms
				p.register(t, e)
				e.leaveShard(&p.ps)
				time.Sleep(ms)
			}
		}, result{20, 0}},
		{"negative: replies without a kernel timestamp", 1, engine(false, true), result{20, 0}},
		{"boundary: nothing in 2 slots of 25", 1, play(except(2, 20), except(2, 70)), result{20, 70}},
		{"boundary: nothing in 3 slots", 1, play(except(3, 20), except(3, 70)), result{}},
		{"corner: no packets", 1, func(*Engine) { time.Sleep(governorTick) }, result{}},
		{"corner: the queue was long before the last 250 ms", 1, func(e *Engine) { play(always(20), always(20))(e); time.Sleep(governorIdle - governorTick) }, result{}},
		{"corner: the ring has old slots when a second is sampled", 1, func(e *Engine) {
			for range 3 {
				play(always(50), always(50))(e)
			}
			play(always(20), always(20))(e)
		}, result{20, 20}},
		{"corner: a wait of 500 ms ends in one slot", 1, func(e *Engine) {
			play(always(20), always(20))(e)
			e.samplePressure(governorTick)
			play(func(at time.Duration) int {
				if at == 100*ms {
					return 520
				}
				return 20
			}, always(20))(e)
		}, result{20, 20}},
		{"corner: the ring has the slots of 320 ms ago in their place", 1, func(e *Engine) { play(always(20), always(20))(e); time.Sleep(320 * ms) }, result{}},
		{"corner: replies that were read before the latest slot began count in that", 1, func(e *Engine) {
			start := time.Now()
			time.Sleep(time.Second)
			play(always(20), always(20))(e)
			for i := range 32 {
				e.shards[0].waits.at(start.Add(time.Duration(i) * slotTime)).reply += time.Second
			}
		}, result{20, 20}},
		{"corner: sampled twice with nothing between", 1, func(e *Engine) { play(always(20), always(20))(e); e.samplePressure(governorTick) }, result{}},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				e := unopenedEngine(t, WithSockets(tc.sockets), WithTimeout(time.Minute))
				tc.run(e)
				s := e.samplePressure(governorTick)
				n := float64(tc.sockets)
				if got := (result{s.sendQueue / n, s.replyQueue / n}); got != tc.expected {
					t.Errorf("%+v, want %+v", got, tc.expected)
				}
			})
		})
	}
}

// TestSampleRaces has the policy decide on samples taken while 8 Pings send, move
// between shards, and have their replies read.
func TestSampleRaces(t *testing.T) {
	const pings, packets, sockets = 8, 200, 4
	orig := writePacket
	t.Cleanup(func() { writePacket = orig })
	writePacket = func(*icmp.PacketConn, []byte, *net.UDPAddr) error { return nil }
	e := unopenedEngine(t, WithSockets(sockets), WithTimeout(time.Millisecond))
	stop := make(chan struct{})
	var governor, wg sync.WaitGroup
	var sent uint64
	sample := func() {
		s := e.samplePressure(governorTick)
		sent += s.packets
		if n := e.policy.next(s); n < 1 || n > sockets {
			t.Errorf("%d sockets, want 1 to %d", n, sockets)
		}
	}
	governor.Go(func() {
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
				sample()
				e.inUse.Store(int32(1 + i%sockets)) //nolint:gosec // small
			}
		}
	})
	for i := range pings {
		wg.Go(func() {
			if _, err := e.Ping(context.Background(), benchAddr(i), packets, 0); err != nil {
				t.Errorf("Ping: %v", err)
			}
		})
	}
	wg.Wait()
	close(stop)
	governor.Wait()
	sample()
	if sent != pings*packets {
		t.Errorf("%d packets in all samples, want %d", sent, pings*packets)
	}
}

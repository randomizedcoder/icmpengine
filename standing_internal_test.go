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
				(&pingSend{sendWait: time.Duration(send(at)) * ms}).countWait(s, slot)
				s.countReplyWait(slot, time.Duration(reply(at))*ms)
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
	// real has the engine send a packet every millisecond that waited for 20, and
	// read its reply a millisecond after that, in a batch or alone.
	real := func(stamped, batch bool) func(*Engine) {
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
		{"positive: packets and replies of the engine", 1, real(true, true), result{20, 1}},
		{"positive: the same, replies one by one", 1, real(true, false), result{20, 1}},
		{"negative: packets of the engine that nothing answers", 1, func(e *Engine) {
			for i := range 250 {
				p := newBenchPing(benchAddr(i))
				p.ps.sendWait = 20 * ms
				p.register(t, e)
				e.leaveShard(&p.ps)
				time.Sleep(ms)
			}
		}, result{20, 0}},
		{"negative: replies without a kernel timestamp", 1, real(false, true), result{20, 0}},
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
				e.shards[0].countReplyWait(e.shards[0].waits.at(start.Add(time.Duration(i)*slotTime)), time.Second)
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
				if got := (result{s.standSend / n, s.standReply / n}); got != tc.expected {
					t.Errorf("%+v, want %+v", got, tc.expected)
				}
			})
		})
	}
}

// TestStandingPolicy checks when the standing policy grows and shrinks. What it
// shares with the queue policy is in TestQueuePolicy.
func TestStandingPolicy(t *testing.T) {
	const busy = 100_000 // packets per second
	const tiny = 1e-6
	// steps are samples that are alike, with these queues per socket.
	type steps struct {
		n           int
		interval    time.Duration
		send, reply float64
		mean        float64 // mean queue to be sent
		rate        float64
		active      int
	}
	stands := func(n int, send, reply float64) steps {
		return steps{n, governorTick, send, reply, send, busy, 1000}
	}
	start := func(limit int, grownTo ...int) func() *thresholdPolicy {
		return func() *thresholdPolicy {
			p := newStandingPolicy(limit)
			for _, n := range grownTo {
				p.grow(n, busy)
			}
			return p
		}
	}
	failed := func() *thresholdPolicy {
		p := start(4, 2)()
		p.growFailed()
		return p
	}
	type result struct{ sockets, changes int }
	tests := []struct {
		description string
		policy      func() *thresholdPolicy
		samples     []steps
		expected    result
	}{
		{"positive: 1,000 stand to be sent, for 2 samples", start(4), []steps{stands(2, 1000, 0)}, result{2, 1}},
		{"positive: 10,000 replies stand, for 2 samples", start(4), []steps{stands(2, 0, 10_000)}, result{2, 1}},
		{"positive: 4 sockets, below half of the rate for 10 s", start(4, 2, 4), []steps{{40, governorTick, 0, 0, 0, busy/2 - 1000, 1000}}, result{2, 1}},
		{"positive: grown by chance, nothing stands for 30 s", start(4, 2), []steps{stands(120, 0, 0)}, result{1, 1}},
		{"negative: a mean of 64 that does not stand", start(4), []steps{{100, governorTick, 0, 0, 64, busy, 1000}}, result{1, 0}},
		{"negative: one sample, then none", start(4), []steps{stands(1, 1000, 0), stands(1, 0, 0), stands(1, 1000, 0)}, result{1, 0}},
		{"negative: too many stand for 1 socket", start(4, 2), []steps{stands(480, 2.1, 0)}, result{2, 0}},
		{"boundary: exactly 8 to be sent", start(4), []steps{stands(100, standingSendQueue, 0)}, result{1, 0}},
		{"boundary: just above 8 to be sent", start(4), []steps{stands(2, standingSendQueue+tiny, 0)}, result{2, 1}},
		{"boundary: exactly 64 to be read", start(4), []steps{stands(100, 0, standingReplyQueue)}, result{1, 0}},
		{"boundary: just above 64 to be read", start(4), []steps{stands(2, 0, standingReplyQueue+tiny)}, result{2, 1}},
		{"boundary: exactly half the limits on 1 socket, for 30 s", start(4, 2), []steps{stands(120, standingSendQueue/4, standingReplyQueue/4)}, result{1, 1}},
		{"boundary: 3 addresses", start(4), []steps{{100, governorTick, 1000, 0, 0, busy, 3}}, result{1, 0}},
		{"boundary: 4 addresses", start(4), []steps{{2, governorTick, 1000, 0, 0, busy, 4}}, result{2, 1}},
		{"boundary: at the maximum", start(4, 2, 4), []steps{stands(100, 1000, 0)}, result{4, 0}},
		{"corner: a sample over no time", start(4), []steps{stands(1, 1000, 0), {5, 0, 1000, 0, 0, 0, 1000}}, result{1, 0}},
		{"corner: 59 s after a failure to grow", failed, []steps{stands(4*59, 1000, 0)}, result{1, 0}},
		{"corner: 60 s after a failure to grow", failed, []steps{stands(4*60, 1000, 0)}, result{2, 1}},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			p := tc.policy()
			sockets, changes := p.sockets, 0
			for _, step := range tc.samples {
				for range step.n {
					n := float64(sockets)
					next := p.next(pressureSample{
						interval: step.interval, active: step.active,
						packets:   uint64(step.rate * step.interval.Seconds()),
						sendWait:  time.Duration(step.mean * n * float64(step.interval)),
						standSend: step.send * n, standReply: step.reply * n,
					})
					if next != sockets {
						changes++
					}
					sockets = next
				}
			}
			if got := (result{sockets, changes}); got != tc.expected {
				t.Errorf("%+v, want %+v", got, tc.expected)
			}
		})
	}
}

// TestSampleRaces has every policy decide on samples taken while 8 Pings send, move
// between shards, and have their replies read.
func TestSampleRaces(t *testing.T) {
	const pings, packets, sockets = 8, 200, 4
	orig := writePacket
	t.Cleanup(func() { writePacket = orig })
	writePacket = func(*icmp.PacketConn, []byte, *net.UDPAddr) error { return nil }
	for _, name := range policyNames {
		t.Run("positive: "+name, func(t *testing.T) {
			usePolicy(t, name)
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
		})
	}
}

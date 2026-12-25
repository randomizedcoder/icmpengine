package icmpengine

import (
	"context"
	"fmt"
	"time"

	"golang.org/x/net/icmp"
)

// With WithAutoSockets the engine chooses how many sockets per family it uses.
// The governor measures how long packets wait, for their send and as unread
// replies, and decide turns that into a number of sockets. Each Ping looks at
// the number before every packet, when it has none outstanding, and moves to
// another socket if its address now belongs there.

const (
	// governorTick is how often the pressure is measured, and governorIdle how
	// often while no Ping is active.
	governorTick = 250 * time.Millisecond
	governorIdle = time.Second

	// growSendQueue and growReplyQueue are the mean numbers of packets per
	// socket waiting to be sent, and of replies waiting to be read, above which
	// one more socket is worth its cost. In the recorded load tests with one
	// socket, a load it handled well had 13 to 24 of each, and one that gained
	// from a second socket had 72 or more to send, or thousands to read. See
	// docs/adaptive-sockets.md.
	growSendQueue  = 32
	growReplyQueue = 256
	// growSamples is for how many samples in a row that has to last.
	growSamples = 2
	// growAddrs is how many active addresses there must be per socket after
	// growing: an address uses one socket, so more sockets than addresses are
	// of no use.
	growAddrs = 2
	// growBackoff is the time without another try after a socket failed to open.
	growBackoff = time.Minute

	// shrinkAfter is how long the packet rate has to stay below half of what it
	// was at the last growth before that growth is undone.
	shrinkAfter = 10 * time.Second

	// A growth is also undone when the queues have been short: when all that
	// waited, over probeFirst, would have made queues of at most half the limits
	// on the sockets before it. A light load that sends in bunches can cause a
	// growth by chance, and its rate never falls. But short queues may be what the
	// growth achieved, so this is a try: if the engine has to grow again within
	// probeRegret, the next try waits twice as long, up to probeMost.
	probeFirst  = 30 * time.Second
	probeMost   = 16 * time.Minute
	probeRegret = 10 * time.Second
)

// pressureSample is what the shards counted during one interval.
type pressureSample struct {
	interval time.Duration
	active   int // addresses with a Ping in flight, at the end
	packets  uint64
	// sendWait and replyWait are how long all packets together waited to be
	// sent, and all replies to be read.
	sendWait, replyWait time.Duration
}

// queues returns the mean number of packets waiting to be sent, and of replies
// waiting to be read, per socket. By Little's law that is the time they all
// waited, divided by the interval.
func (s pressureSample) queues(sockets int) (send, reply float64) {
	total := float64(s.interval) * float64(sockets)
	return float64(s.sendWait) / total, float64(s.replyWait) / total
}

// governorState is what decide remembers between samples.
type governorState struct {
	limit   int // the most sockets
	sockets int // now
	pressed int // samples of pressure in a row
	// grown holds the growths that have not been undone, the last one at
	// depth-1. Doubling from 1 to maxSockets takes 6.
	grown   [8]growth
	depth   int
	low     time.Duration // how long the rate has been below half that of the last growth
	backoff time.Duration // how long not to grow

	calm      pressureSample // the sum of the samples since the last look at the queues
	probeWait time.Duration  // how much it takes for the next look; 0 for probeFirst
	regret    time.Duration  // how much longer a growth means that the last try was wrong
}

// undo takes back the last growth.
func (st *governorState) undo() {
	st.depth--
	st.sockets = st.grown[st.depth].from
	st.pressed, st.low, st.calm = 0, 0, pressureSample{}
}

// growth is one step up: the number of sockets before it, and the packets per
// second at the time.
type growth struct {
	from int
	rate float64
}

// decide returns the state after a sample; its sockets is the number to use from
// now on.
func decide(st governorState, s pressureSample) governorState {
	if s.interval <= 0 {
		return st
	}
	st.backoff = max(st.backoff-s.interval, 0)
	st.regret = max(st.regret-s.interval, 0)
	st.probeWait = max(st.probeWait, probeFirst)
	rate := float64(s.packets) / s.interval.Seconds()

	if send, reply := s.queues(st.sockets); send > growSendQueue || reply > growReplyQueue {
		st.pressed++
	} else {
		st.pressed = 0
	}
	if to := min(2*st.sockets, st.limit); st.pressed >= growSamples && to > st.sockets &&
		s.active >= growAddrs*to && st.backoff == 0 {
		st.grown[st.depth] = growth{from: st.sockets, rate: rate}
		st.depth++
		st.sockets, st.pressed, st.low, st.calm = to, 0, 0, pressureSample{}
		if st.regret > 0 {
			st.probeWait, st.regret = min(2*st.probeWait, probeMost), 0
		}
		return st
	}

	if st.depth == 0 {
		return st
	}
	last := st.grown[st.depth-1]
	if rate >= last.rate/2 {
		st.low = 0
	} else if st.low += s.interval; st.low >= shrinkAfter {
		st.undo()
		st.probeWait = probeFirst // it is another load now
		return st
	}

	st.calm.interval += s.interval
	st.calm.sendWait += s.sendWait
	st.calm.replyWait += s.replyWait
	if st.calm.interval < st.probeWait {
		return st
	}
	send, reply := st.calm.queues(last.from)
	st.calm = pressureSample{}
	if send <= growSendQueue/2 && reply <= growReplyQueue/2 {
		st.undo()
		st.regret = probeRegret
	}
	return st
}

// governor adapts the number of sockets to the load until the engine closes.
func (e *Engine) governor() {
	defer e.governorWG.Done()
	var timer sleepTimer
	defer timer.stop()
	st := governorState{limit: e.nSockets, sockets: e.Sockets()}
	last, wait := time.Now(), governorTick
	for timer.sleepOrWake(e.ctx, wait, nil) == sleepDone {
		now := time.Now()
		s := e.samplePressure(now.Sub(last))
		last = now
		wait = governorTick
		if s.active == 0 {
			wait = governorIdle
		}
		next := decide(st, s)
		if next.sockets > st.sockets {
			if err := e.grow(next.sockets); err != nil {
				if e.ctx.Err() != nil {
					return
				}
				e.logger.Warn("opening more sockets", "sockets", st.sockets, "wanted", next.sockets, "retry", growBackoff, "err", err)
				st.pressed, st.backoff = 0, growBackoff
				continue
			}
		} else if next.sockets < st.sockets {
			// The sockets stay open: replies to them still come, and growing
			// again costs nothing.
			e.inUse.Store(int32(next.sockets)) //nolint:gosec // at most maxSockets
		}
		if next.sockets != st.sockets && e.debugOn() {
			send, reply := s.queues(st.sockets)
			e.logger.Debug("sockets per family changed", "from", st.sockets, "to", next.sockets,
				"sendQueue", send, "replyQueue", reply, "active", s.active, "packets", s.packets)
		}
		st = next
	}
}

// samplePressure takes what the shards counted since the last call, interval ago.
func (e *Engine) samplePressure(interval time.Duration) pressureSample {
	sum := pressureSample{interval: interval}
	for _, s := range e.shards {
		s.mu.Lock()
		sum.active += len(s.active)
		sum.packets += s.packets
		sum.sendWait += s.sendWait
		sum.replyWait += s.replyWait
		s.packets, s.sendWait, s.replyWait = 0, 0, 0
		s.mu.Unlock()
	}
	return sum
}

// grow makes the Pings use n sockets per family. It opens those that have not
// been opened yet, for every available family or none, and starts their
// receivers.
func (e *Engine) grow(n int) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	type opened struct {
		proto protocol
		index int
		sock  *icmp.PacketConn
	}
	var socks []opened
	undo := func(err error) error {
		for _, o := range socks {
			_ = o.sock.Close() // err is the one worth reporting
		}
		return err
	}
	for _, p := range e.protocols {
		for i, have := range e.sockets[p][:min(n, len(e.sockets[p]))] { // none if unavailable
			if have != nil {
				continue
			}
			sock, err := e.openSocket(p)
			if err != nil {
				return undo(err)
			}
			socks = append(socks, opened{p, i, sock})
		}
	}
	// Close cancels the context, and then takes e.mu to wake the receivers of
	// the sockets it finds. So it either finds these or is seen here.
	if err := e.ctx.Err(); err != nil {
		return undo(fmt.Errorf("icmpengine: engine closed: %w", context.Cause(e.ctx)))
	}
	for _, o := range socks {
		e.sockets[o.proto][o.index] = o.sock
		for r := range e.receivers[o.proto] {
			e.startReceiver(o.proto, o.index, r)
		}
	}
	// Last: a Ping that reads n finds the sockets.
	e.inUse.Store(int32(n)) //nolint:gosec // at most maxSockets
	return nil
}

// Sockets returns how many sockets per address family the engine sends from
// now: the number given to WithSockets, or with WithAutoSockets the one it
// has chosen for the present load. With WithAutoSockets, sockets that are no
// longer sent from stay open until Close.
func (e *Engine) Sockets() int { return int(e.inUse.Load()) }

// followSockets moves ps to the shard and the socket its address belongs to, if
// the number of sockets has changed since it last looked. It must have no packet
// outstanding. Replies to its earlier packets still come to the old socket,
// where they are unknown, as they would be here: those packets have resolved.
func (e *Engine) followSockets(ps *pingSend) {
	n := e.Sockets()
	if n == ps.sockets {
		return
	}
	ps.sockets = n
	i := socketIndex(ps.addr, n)
	to, from := e.shards[i], ps.shard
	if to == from {
		return
	}
	// Join before leaving, one lock at a time. Close waits for this Ping, which
	// is counted already, so there is no need to check the context here.
	to.mu.Lock()
	to.active[ps.addr]++
	to.mu.Unlock()
	if e.onMove != nil {
		e.onMove()
	}
	e.leaveShard(ps)
	ps.shard = to
	if socks := e.sockets[ps.proto]; len(socks) > 0 {
		ps.socket = socks[i]
	}
}

package icmpengine

import (
	"context"
	"fmt"
	"time"

	"golang.org/x/net/icmp"
)

// With WithAutoSockets the engine chooses how many sockets per family it uses.
// The governor measures how long packets wait, for their send and as unread
// replies, and a policy turns that into a number of sockets. Each Ping looks at
// the number before every packet, when it has none outstanding, and moves to
// another socket if its address now belongs there.

const (
	// governorTick is how often the pressure is measured, and governorIdle how
	// often while no Ping is active.
	governorTick = 250 * time.Millisecond
	governorIdle = time.Second
	// watchTick is how often the receive buffers are looked at while several sockets are
	// in use but not all that may be, and in the first watchFor after a change to fewer.
	// Otherwise it is with each sample.
	watchTick = 10 * time.Millisecond
	watchFor  = 10 * time.Second
)

// pressureSample is what the shards counted during one interval.
type pressureSample struct {
	interval time.Duration
	active   int // addresses with a Ping in flight, at the end
	packets  uint64
	// sendQueue and replyQueue are the packets that stood to be sent, and the
	// replies that stood to be read, during the last governorTick, of all sockets.
	sendQueue, replyQueue float64
	// fill is how full the fullest receive buffer in use was at any look, from 0 to 1.
	// It is 0 if that is not known.
	fill float64
}

// governor adapts the number of sockets to the load until the engine closes. It
// samples the pressure every governorTick, and looks at the receive buffers more often
// when more sockets may be needed soon. A packet that waited too long to be sent wakes it, if
// there may be more sockets, and then it looks every watchTick until none does.
func (e *Engine) governor() {
	defer e.governorWG.Done()
	var (
		timer    sleepTimer
		buffers  bufferGauges
		fill     float64      // the most since the last sample
		active   int          // addresses, at the last sample
		last     = time.Now() // the last sample
		looked   = last
		due      = last.Add(governorTick) // the next one
		watching time.Time                // until when, after a step down
		late     bool                     // packets were, or are said to be: look again soon
		checked  = last                   // when that was looked at
		wake     = e.slow.wake            // nil while it is not to be woken
	)
	defer timer.stop()
	buffers.add(e)
	for wait := governorTick; ; {
		slept := timer.sleepOrWake(e.ctx, wait, wake)
		if slept == sleepCanceled {
			return
		}
		now := time.Now()
		if slept == sleepWoken {
			// Not a look yet: packets that all waited for the same reason, which is over,
			// come to their writes within a moment, and must not be seen by two looks.
			checked, late, wake = now, true, nil
			wait = min(due.Sub(now), watchTick)
			continue
		}
		have := e.Sockets()
		l := buffers.look(have)
		if want := e.policy.looked(l, active); want != have {
			n, ok := e.use(want, have, "receive buffer too full",
				"fill", l.fill, "bytes", l.used, "dropped", l.dropped, "sinceLastLook", now.Sub(looked))
			if !ok {
				return
			}
			buffers.add(e)
			have, watching = n, time.Time{}
		}
		fill, looked = max(fill, l.fill), now
		if since := now.Sub(checked); since >= watchTick {
			if late, checked = e.slow.take(), now; late {
				active = e.activeAddrs() // the last sample may be from before all of them
			}
			if want := e.policy.sent(late, active); want != have {
				n, ok := e.use(want, have, "sends too slow", "active", active, "sinceLastLook", since)
				if !ok {
					return
				}
				buffers.add(e)
				have, watching = n, time.Time{}
			}
		}

		if !now.Before(due) {
			s := e.samplePressure(now.Sub(last))
			s.fill = fill
			last, fill, active = now, 0, s.active
			next := governorTick
			if active == 0 {
				next = governorIdle
			}
			due = now.Add(next)
			if want := e.policy.next(s); want != have {
				n, ok := e.use(want, have, "sample",
					"sendQueue", s.sendQueue, "replyQueue", s.replyQueue, "fill", s.fill, "active", s.active, "packets", s.packets)
				if !ok {
					return
				}
				buffers.add(e)
				watching = time.Time{}
				if n < have {
					watching = now.Add(watchFor)
				}
				have = n
			}
		}
		wait = due.Sub(now)
		few := have > 1 && have < e.policy.limit
		if active > 0 && l.known && (few || now.Before(watching)) {
			wait = min(wait, watchTick)
		}
		wake = e.slow.wake
		switch {
		case have >= e.policy.limit:
			wake = nil // no more sockets to be had
		case late:
			wait, wake = min(wait, watchTick), nil
		}
	}
}

// activeAddrs returns how many addresses have a Ping in flight.
func (e *Engine) activeAddrs() (n int) {
	for _, s := range e.shards {
		s.mu.Lock()
		n += len(s.active)
		s.mu.Unlock()
	}
	return n
}

// use makes the Pings use want sockets per family instead of have, as the policy has
// decided, and tells the policy if that fails. It returns how many are in use then, and
// false if the engine is closing. The reason and its details are for the log.
func (e *Engine) use(want, have int, reason string, details ...any) (int, bool) {
	if want > have {
		if err := e.grow(want); err != nil {
			if e.ctx.Err() != nil {
				return have, false
			}
			e.logger.Warn("opening more sockets", "sockets", have, "wanted", want, "retry", growBackoff, "err", err)
			e.policy.growFailed()
			return have, true
		}
	} else {
		// The sockets stay open: replies to them still come, and growing
		// again costs nothing.
		e.inUse.Store(int32(want)) //nolint:gosec // at most maxSockets
	}
	if e.debugOn() {
		e.logger.Debug("sockets per family changed", append([]any{"from", have, "to", want, "reason", reason}, details...)...)
	}
	return want, true
}

// samplePressure takes what the shards counted since the last call, interval ago.
func (e *Engine) samplePressure(interval time.Duration) pressureSample {
	sum := pressureSample{interval: interval}
	var slots [standingSlots]waitSlot
	now := int64(time.Since(e.epoch) / slotTime)
	for _, s := range e.shards {
		s.mu.Lock()
		sum.active += len(s.active)
		sum.packets += s.packets
		s.packets = 0
		s.waits.take(now, &slots)
		s.mu.Unlock()
	}
	sum.sendQueue, sum.replyQueue = standing(&slots)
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

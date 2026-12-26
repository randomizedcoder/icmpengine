package icmpengine

import "time"

const (
	// growSendQueue and growReplyQueue are the standing queues per socket, of
	// packets to be sent and of replies to be read, above which one more socket is
	// worth its cost. See standing.go for what stands, and
	// docs/adaptive-sockets.md for the loads they were chosen by.
	growSendQueue  = 8
	growReplyQueue = 64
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

	// probeFirst, probeMost and probeRegret are the schedule of a trial.
	probeFirst  = 30 * time.Second
	probeMost   = 16 * time.Minute
	probeRegret = 10 * time.Second

	// tryFill is how full a receive buffer may have been, as a share of its size, for a
	// trial with fewer sockets, and backFill above which the sockets are too few. A
	// buffer took at least 60 ms from a quarter to full: see
	// docs/experiments/shrink-loss-calibration.md.
	tryFill  = 1.0 / 16
	backFill = 1.0 / 4
	// growBytes is how much there must be in a buffer that is more than backFill full for
	// more sockets than there ever were, if none was dropped. A quarter of a small buffer
	// is a normal bunch, and the rest fills faster than anyone can look.
	growBytes = 1 << 20
	// growSettle is how long after a growth a full buffer may still be the backlog from
	// before it, unless a look has seen it emptier meanwhile.
	growSettle = time.Second
	// rateSamples is which sample after a growth by a full buffer, or by slow sends, has the
	// packet rate of that growth. The first one began before it.
	rateSamples = 2

	// slowSend is how long a packet waits to be sent at most, unless the sockets are too few:
	// they are after slowLooks looks in a row that each found one that waited longer. One look
	// is not enough, as a process that was held up has many at once. See
	// docs/experiments/slow-sends-calibration.md.
	slowSend  = 40 * time.Millisecond
	slowLooks = 3
)

// growth is one step up: the number of sockets before it, and the packets per
// second at the time.
type growth struct {
	from int
	rate float64
	// early is how many samples there still are until the one that has the rate, if the
	// growth came before the load that caused it was in a sample; else 0.
	early int
}

// sampled gives an early growth its rate, if that is higher than the one before it:
// a growth is undone when the rate falls, so it must not have the rate from before
// a burst.
func (g *growth) sampled(rate float64) {
	if g.early == 0 {
		return
	}
	if g.early--; g.early == 0 {
		g.rate = max(g.rate, rate)
	}
}

// trial says when to try another number of sockets, where only trying can tell:
// after probeFirst, and each time that the try was wrong after twice as long, up to
// probeMost.
type trial struct {
	wait   time.Duration // until the next try
	regret time.Duration // how much longer a growth means that the last try was wrong
}

func newTrial() trial { return trial{wait: probeFirst} }

func (t *trial) pass(d time.Duration) { t.regret = max(t.regret-d, 0) }

// wrong says that the last try was wrong.
func (t *trial) wrong() { t.wait, t.regret = min(2*t.wait, probeMost), 0 }

// shrunk says that a try with fewer sockets began. It was wrong if grew follows
// within probeRegret.
func (t *trial) shrunk() { t.regret = probeRegret }

func (t *trial) grew() {
	if t.regret > 0 {
		t.wrong()
	}
}

// policy chooses the number of sockets per family by the standing queues, as CoDel
// does for packets and Shenango for the cores of a process. It is used by one
// goroutine, starts at 1 socket, and assumes that the number it returned last is in
// use.
//
// It grows when a standing queue is longer than its limit. It shrinks when the
// packet rate has fallen, or as a trial when the queues have been short: when all
// that waited since the last look would have made queues of at most half the limits
// on the sockets before the last growth. A light load can cause a growth by chance,
// and its rate never falls. But short queues may be what the growth achieved, so
// only a trial can tell.
//
// Both kinds of short queues can hide pulses that fill a receive buffer. So there is no
// trial if a buffer was more than tryFill full, and the governor tells looked about the
// buffers between the samples too, which goes to more sockets if one gets too full.
//
// A sample is also too slow for a load that rises at once: packets time out waiting to be
// sent before two samples have passed. So the governor also tells sent about slow sends.
type policy struct {
	limit   int // the most sockets
	sockets int // now
	most    int // that there were, and so are open
	// grown holds the growths that have not been undone, the last one at
	// depth-1. Doubling from 1 to maxSockets takes 6.
	grown   [8]growth
	depth   int
	backoff time.Duration // how long not to grow
	settle  time.Duration // how long full buffers may still be from before the last growth
	trial   trial
	tried   bool    // the last change was to fewer sockets
	rate    float64 // packets per second in the last sample

	slow       int           // looks in a row with slow sends
	slowSettle time.Duration // how long slow sends may still be from before the last growth

	pressed int           // samples of pressure in a row
	low     time.Duration // how long the rate has been below half that of the last growth

	// calm is how long the queues have been watched for the trial, and calmSend
	// and calmReply are the queues times that.
	calm                time.Duration
	calmSend, calmReply float64
}

// newPolicy returns a policy for at most limit sockets.
func newPolicy(limit int) *policy {
	return &policy{limit: limit, sockets: 1, most: 1, trial: newTrial()}
}

// up returns the number of sockets after growing, and whether that is possible
// with so many active addresses.
func (p *policy) up(active int) (to int, ok bool) {
	to = min(2*p.sockets, p.limit)
	return to, to > p.sockets && active >= growAddrs*to && p.backoff == 0
}

func (p *policy) grow(to int, rate float64) {
	p.grown[p.depth] = growth{from: p.sockets, rate: rate}
	p.depth++
	p.sockets = to
	p.most = max(p.most, to)
	p.tried = false
	p.settle, p.slowSettle = growSettle, growSettle
	p.changed()
}

// growEarly grows because of a full buffer or slow sends, which may be sooner than any
// sample tells.
func (p *policy) growEarly(to int) {
	p.grow(to, p.rate)
	p.grown[p.depth-1].early = rateSamples
}

// undo takes back the last growth.
func (p *policy) undo() {
	p.depth--
	p.sockets = p.grown[p.depth].from
	p.changed()
}

// changed forgets what was seen with another number of sockets.
func (p *policy) changed() {
	p.pressed, p.low, p.slow = 0, 0, 0
	p.calm, p.calmSend, p.calmReply = 0, 0, 0
}

// growFailed says that the last growth could not be made: the number is what it was
// before, and stays that for growBackoff.
func (p *policy) growFailed() {
	p.undo()
	p.most = p.sockets // more than before were wanted, as those before are open
	p.backoff = growBackoff
}

// looked says how full the receive buffers are, with so many active addresses, and
// returns the number of sockets to use from now on. It doubles them at once if a buffer is
// too full, but only once for the same backlog.
func (p *policy) looked(l bufferLook, active int) int {
	if l.fill <= backFill {
		p.settle = 0
		return p.sockets
	}
	if p.settle > 0 {
		return p.sockets
	}
	if p.sockets < p.most {
		return p.goBack()
	}
	// No try can be wrong here: after one there are open sockets to go back to.
	if to, ok := p.up(active); ok && (l.dropped > 0 || l.used >= growBytes) {
		p.growEarly(to)
	}
	return p.sockets
}

// sent says whether a packet waited longer than slowSend to be sent since the last look, with
// so many active addresses, and returns the number of sockets to use from now on. After
// slowLooks looks in a row it doubles them, or goes back to those that are open. What waited
// for the sockets before that does not count again.
func (p *policy) sent(late bool, active int) int {
	if !late {
		p.slow, p.slowSettle = 0, 0
		return p.sockets
	}
	if p.slowSettle > 0 {
		return p.sockets
	}
	if p.slow++; p.slow < slowLooks {
		return p.sockets
	}
	if p.sockets < p.most {
		return p.goBack()
	}
	if to, ok := p.up(active); ok {
		p.growEarly(to)
	}
	return p.sockets
}

// goBack returns to the number of sockets before the last step down, if there was one.
// That step was wrong. It needs no socket opened, so growBackoff does not matter, and no
// more addresses.
func (p *policy) goBack() int {
	if p.sockets == p.most {
		return p.sockets
	}
	tried := p.tried
	p.growEarly(min(2*p.sockets, p.most))
	if tried {
		p.trial.wrong()
	}
	return p.sockets
}

// next returns the number of sockets to use from now on.
func (p *policy) next(s pressureSample) int {
	if s.interval <= 0 {
		return p.sockets
	}
	p.backoff = max(p.backoff-s.interval, 0)
	p.settle = max(p.settle-s.interval, 0)
	p.slowSettle = max(p.slowSettle-s.interval, 0)
	p.trial.pass(s.interval)
	rate := float64(s.packets) / s.interval.Seconds()
	p.rate = rate
	for i := range p.depth { // two growths can come within one sample
		p.grown[i].sampled(rate)
	}

	n := float64(p.sockets)
	if s.sendQueue > growSendQueue*n || s.replyQueue > growReplyQueue*n {
		p.pressed++
	} else {
		p.pressed = 0
	}
	if to, ok := p.up(s.active); ok && p.pressed >= growSamples {
		p.grow(to, rate)
		p.trial.grew()
		return p.sockets
	}

	if p.depth == 0 {
		return p.sockets
	}
	last := p.grown[p.depth-1]
	if rate >= last.rate/2 {
		p.low = 0
	} else if p.low += s.interval; p.low >= shrinkAfter {
		p.undo()
		p.tried = true
		p.trial = newTrial() // it is another load now
		return p.sockets
	}

	if s.fill > tryFill {
		p.calm, p.calmSend, p.calmReply = 0, 0, 0
		return p.sockets
	}
	p.calm += s.interval
	p.calmSend += s.sendQueue * float64(s.interval)
	p.calmReply += s.replyQueue * float64(s.interval)
	if p.calm < p.trial.wait {
		return p.sockets
	}
	most := float64(p.calm) * float64(last.from) / 2
	short := p.calmSend <= growSendQueue*most && p.calmReply <= growReplyQueue*most
	p.calm, p.calmSend, p.calmReply = 0, 0, 0
	if short {
		p.undo()
		p.tried = true
		p.trial.shrunk()
	}
	return p.sockets
}

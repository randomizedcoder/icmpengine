package icmpengine

import (
	"fmt"
	"time"
)

const (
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

	// probeFirst, probeMost and probeRegret are the schedule of a trial.
	probeFirst  = 30 * time.Second
	probeMost   = 16 * time.Minute
	probeRegret = 10 * time.Second
)

// autoPolicy names the policy of WithAutoSockets; empty means queue. It is set
// when linking, to compare policies in a load test:
//
//	-ldflags "-X github.com/randomizedcoder/icmpengine.autoPolicy=queue"
var autoPolicy string

// policy chooses the number of sockets per family. It is used by one goroutine,
// starts at 1 socket, and assumes that the number it returned last is in use.
type policy interface {
	// next returns the number of sockets to use from now on.
	next(s pressureSample) int
	// growFailed says that the last growth could not be made: the number is
	// what it was before, and the policy leaves it at that for growBackoff.
	growFailed()
}

// newPolicy returns the policy with a name, for at most limit sockets.
func newPolicy(name string, limit int) (policy, error) {
	switch name {
	case "", "queue":
		return newQueuePolicy(limit), nil
	case "standing":
		return newStandingPolicy(limit), nil
	case "climb":
		return newClimbPolicy(limit), nil
	}
	return nil, fmt.Errorf("icmpengine: unknown policy %q for the number of sockets", name)
}

// ladder is what all policies share: the number of sockets, how it got there, and
// when it may grow.
type ladder struct {
	limit   int // the most sockets
	sockets int // now
	// grown holds the growths that have not been undone, the last one at
	// depth-1. Doubling from 1 to maxSockets takes 6.
	grown   [8]growth
	depth   int
	backoff time.Duration // how long not to grow
}

// growth is one step up: the number of sockets before it, and the packets per
// second at the time.
type growth struct {
	from int
	rate float64
}

// pass lets time pass.
func (l *ladder) pass(d time.Duration) { l.backoff = max(l.backoff-d, 0) }

// up returns the number of sockets after growing, and whether that is possible
// with so many active addresses.
func (l *ladder) up(active int) (to int, ok bool) {
	to = min(2*l.sockets, l.limit)
	return to, to > l.sockets && active >= growAddrs*to && l.backoff == 0
}

func (l *ladder) grow(to int, rate float64) {
	l.grown[l.depth] = growth{from: l.sockets, rate: rate}
	l.depth++
	l.sockets = to
}

// undo takes back the last growth.
func (l *ladder) undo() {
	l.depth--
	l.sockets = l.grown[l.depth].from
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

// thresholdPolicy grows when a queue is longer than a threshold.
//
// It shrinks when the packet rate has fallen, or as a trial when the queues have
// been short: when all that waited since the last look would have made queues of at
// most half the thresholds on the sockets before the last growth. A light load can
// cause a growth by chance, and its rate never falls. But short queues may be what
// the growth achieved, so only a trial can tell.
type thresholdPolicy struct {
	ladder
	trial
	// queues returns the queues to be sent and to be read, of all sockets.
	queues                func(s pressureSample) (send, reply float64)
	sendLimit, replyLimit float64 // per socket

	pressed int           // samples of pressure in a row
	low     time.Duration // how long the rate has been below half that of the last growth

	// calm is how long the queues have been watched for the trial, and calmSend
	// and calmReply are the queues times that.
	calm                time.Duration
	calmSend, calmReply float64
}

// newQueuePolicy returns the policy that looks at the mean length of the queues,
// as SEDA's controller of thread pools does.
func newQueuePolicy(limit int) *thresholdPolicy {
	return &thresholdPolicy{
		ladder: ladder{limit: limit, sockets: 1}, trial: newTrial(),
		queues:    func(s pressureSample) (float64, float64) { return s.queues(1) },
		sendLimit: growSendQueue, replyLimit: growReplyQueue,
	}
}

// changed forgets what was seen with another number of sockets.
func (p *thresholdPolicy) changed() {
	p.pressed, p.low = 0, 0
	p.calm, p.calmSend, p.calmReply = 0, 0, 0
}

func (p *thresholdPolicy) growFailed() {
	p.undo()
	p.changed()
	p.backoff = growBackoff
}

func (p *thresholdPolicy) next(s pressureSample) int {
	if s.interval <= 0 {
		return p.sockets
	}
	p.ladder.pass(s.interval)
	p.trial.pass(s.interval)
	rate := float64(s.packets) / s.interval.Seconds()
	send, reply := p.queues(s)

	n := float64(p.sockets)
	if send > p.sendLimit*n || reply > p.replyLimit*n {
		p.pressed++
	} else {
		p.pressed = 0
	}
	if to, ok := p.up(s.active); ok && p.pressed >= growSamples {
		p.grow(to, rate)
		p.grew()
		p.changed()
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
		p.changed()
		p.trial = newTrial() // it is another load now
		return p.sockets
	}

	p.calm += s.interval
	p.calmSend += send * float64(s.interval)
	p.calmReply += reply * float64(s.interval)
	if p.calm < p.wait {
		return p.sockets
	}
	most := float64(p.calm) * float64(last.from) / 2
	short := p.calmSend <= p.sendLimit*most && p.calmReply <= p.replyLimit*most
	p.calm, p.calmSend, p.calmReply = 0, 0, 0
	if short {
		p.undo()
		p.changed()
		p.shrunk()
	}
	return p.sockets
}

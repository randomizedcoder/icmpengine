package icmpengine

import "time"

const (
	// climbWindow is how long the rate is measured, before and after a change.
	climbWindow = time.Second
	// climbGain is the least gain, and climbLoss the least loss, that counts, in
	// percent. More sockets must bring something, and fewer must cost nothing.
	climbGain = 5
	climbLoss = 2
	// climbLeast is the least number of replies per second to climb for. A
	// smaller number of packets is no load for one socket, and its rate is too
	// uneven to compare.
	climbLeast = 1000
)

// climbPolicy tries another number of sockets and keeps it if that makes the
// engine read more replies, or no fewer with less, as the thread pool of .NET does.
// It counts replies, not packets sent, so that losing some counts against a number.
//
// The first try comes after one climbWindow. While tries are right the next follows
// at once; after a wrong one it is a trial, in the other direction if there is one.
// If the rate doubles or halves from one sample to the next, that is another load,
// and it starts again.
type climbPolicy struct {
	ladder
	trial
	down   bool          // direction of the next try
	waited time.Duration // since the last try
	due    time.Duration // when the next try comes

	settle bool // the next sample has the change in it: skip it
	rate   climbRate
	before float64 // replies per second in the last window; 0 if none yet for this load

	trying bool // since a change that has not been judged
	from   int  // the number of sockets before it
}

// climbRate sums samples.
type climbRate struct {
	interval time.Duration
	replies  uint64
}

func (r climbRate) perSecond() float64 { return float64(r.replies) / r.interval.Seconds() }

func newClimbPolicy(limit int) *climbPolicy {
	return &climbPolicy{ladder: ladder{limit: limit, sockets: 1}, trial: newTrial()}
}

func (p *climbPolicy) growFailed() {
	p.undo()
	p.trying, p.settle = false, false
	p.waited, p.due = 0, growBackoff
	p.backoff = growBackoff
}

// change starts measuring with another number of sockets.
func (p *climbPolicy) change(to int, rate float64) {
	p.from = p.sockets
	if to > p.sockets {
		p.grow(to, rate)
	} else {
		p.undo()
	}
	p.rate, p.settle = climbRate{}, true
}

// anotherLoad forgets what was learned about the load. A try in progress is void.
func (p *climbPolicy) anotherLoad(down bool) {
	if p.trying {
		p.trying = false
		p.change(p.from, 0)
	}
	p.trial = newTrial()
	p.down, p.waited, p.due = down, 0, 0
	p.rate, p.before = climbRate{}, 0
}

// way returns the number of sockets of a try in the present direction, and whether
// it is possible.
func (p *climbPolicy) way(active int) (to int, ok bool) {
	if !p.down {
		return p.up(active)
	}
	if p.depth == 0 {
		return p.sockets, false
	}
	return p.grown[p.depth-1].from, true
}

// try begins the next try, in the other direction if there is no way on.
func (p *climbPolicy) try(active int) {
	to, ok := p.way(active)
	if !ok {
		p.down = !p.down
		to, ok = p.way(active)
	}
	if ok {
		p.change(to, p.before)
		p.trying = true
	}
}

// judge ends a try, with the rate since the change.
func (p *climbPolicy) judge(after float64, active int) {
	p.trying, p.waited = false, 0
	keep := 100*after >= (100+climbGain)*p.before
	if p.down {
		keep = 100*after > (100-climbLoss)*p.before
	}
	if keep {
		p.before, p.due = after, 0
		if _, ok := p.way(active); !ok {
			p.due = p.wait // the way back
		}
		return
	}
	p.change(p.from, p.before)
	p.due = p.wait
	p.wrong()
	p.down = !p.down
}

func (p *climbPolicy) next(s pressureSample) int {
	if s.interval <= 0 {
		return p.sockets
	}
	p.ladder.pass(s.interval)
	p.waited += s.interval
	if p.settle {
		p.settle = false
		return p.sockets
	}

	// Compare with the samples since a change, if there are any, as the change may
	// have changed the rate.
	rate, sofar := float64(s.replies)/s.interval.Seconds(), p.before
	if p.rate.interval > 0 {
		sofar = p.rate.perSecond()
	} else if p.trying {
		sofar = rate
	}
	if big := max(rate, sofar) >= climbLeast; big && (p.before > 0 || p.rate.interval > 0) &&
		(rate >= 2*sofar || rate <= sofar/2) {
		p.anotherLoad(rate < sofar)
		return p.sockets
	}

	p.rate.interval += s.interval
	p.rate.replies += s.replies
	if p.rate.interval < climbWindow {
		return p.sockets
	}
	now := p.rate.perSecond()
	p.rate = climbRate{}
	switch {
	case now < climbLeast:
		p.trying = false
		if p.depth > 0 {
			p.change(p.grown[p.depth-1].from, now)
		}
		p.before = now
	case p.trying:
		p.judge(now, s.active)
	default:
		p.before = now
	}
	if p.before >= climbLeast && !p.settle && p.waited >= p.due {
		p.try(s.active)
	}
	return p.sockets
}

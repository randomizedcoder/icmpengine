package icmpengine

import "time"

// Each shard of the tracker has an expirer, which keeps a single sleep timer
// for the shard's soonest-expiring outstanding ping. It is started lazily by
// Ping (via ensureExpirer) and stops itself once the shard's queue drains, so
// it only runs while pings are in flight.

// ensureExpirer sees to it that a request pushed to s with this expiry times out
// when it should: it starts the expirer goroutine if it is not running, and
// wakes it if it sleeps for a later expiry. It must be called after the push,
// with s.mu still held.
func (e *Engine) ensureExpirer(s *trackerShard, expiry time.Time) {
	if s.expirerRun {
		// With one timeout for every Ping no push is sooner, and this is only
		// a comparison. Between sleeps sleepUntil is out of date, but then the
		// expirer looks at the queue again anyway.
		if expiry.Before(s.sleepUntil) {
			select {
			case s.wake <- struct{}{}:
			default: // already signaled, and it will see this push too
			}
		}
		return
	}
	s.expirerRun = true
	e.expirerWG.Add(1)
	go e.expirer(s)
}

// expirer waits for the soonest outstanding ping of s to expire, then reports it as
// a timeout unless a reply removed it first. In fake-success mode it instead
// synthesizes an immediate success for every non-dropped ping.
func (e *Engine) expirer(s *trackerShard) {
	defer e.expirerWG.Done()
	if e.debugOn() {
		e.logger.Debug("expirer started", "fakeSuccess", e.fakeSuccess)
	}

	for {
		select {
		case <-e.ctx.Done():
			return
		default:
		}

		s.mu.Lock()
		p, ok := s.queue.peek()
		if !ok {
			// Nothing outstanding: stop, so Ping re-arms us on the next push.
			s.expirerRun = false
			s.mu.Unlock()
			if e.debugOn() {
				e.logger.Debug("expirer idle, stopping")
			}
			return
		}

		if e.fakeSuccess && !p.fakeDrop {
			s.queue.removeEntry(p)
			s.mu.Unlock()

			p.sink.results <- pingResult{Pkt: p.pkt, RTT: time.Since(p.send), HopLimit: -1}
			continue
		}

		wait := time.Until(p.expiry)
		if wait <= 0 {
			s.queue.removeEntry(p)
			s.mu.Unlock()
			p.sink.results <- pingResult{Pkt: p.pkt, outcome: resultFailed}
			continue
		}

		// Set before the unlock, so that a sooner push either was seen by the
		// peek above or sees what it has to be sooner than.
		s.sleepUntil = p.expiry
		s.mu.Unlock()

		// After the sleep, look again rather than at p: a reply may have resolved
		// its packet, and the entry may be a later packet's.
		if s.expiryTimer.sleepOrWake(e.ctx, wait, s.wake) == sleepCanceled {
			return
		}
	}
}

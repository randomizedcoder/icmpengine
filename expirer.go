package icmpengine

import "time"

// The expirer keeps a single sleep timer for the soonest-expiring outstanding
// ping. It is started lazily by Ping (via ensureExpirer) and stops itself once
// the queue drains, so it only runs while pings are in flight.
//
// A single expirer is sufficient for current workloads. Per-protocol expirers
// (or one expiry per batch) would add parallelism if that ever becomes a
// bottleneck.

// ensureExpirer sees to it that a request pushed with this expiry times out
// when it should: it starts the expirer goroutine if it is not running, and
// wakes it if it sleeps for a later expiry. It must be called after the push,
// with e.mu still held.
func (e *Engine) ensureExpirer(expiry time.Time) {
	if e.expirerRun {
		// With one timeout for every Ping no push is sooner, and this is only
		// a comparison. Between sleeps sleepUntil is out of date, but then the
		// expirer looks at the queue again anyway.
		if expiry.Before(e.sleepUntil) {
			select {
			case e.wake <- struct{}{}:
			default: // already signaled, and it will see this push too
			}
		}
		return
	}
	e.expirerRun = true
	e.expirerWG.Add(1)
	go e.expirer()
}

// expirer waits for the soonest outstanding ping to expire, then reports it as
// a timeout unless a reply removed it first. In fake-success mode it instead
// synthesizes an immediate success for every non-dropped ping.
func (e *Engine) expirer() {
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

		e.mu.Lock()
		p, ok := e.queue.peek()
		if !ok {
			// Nothing outstanding: stop, so Ping re-arms us on the next push.
			e.expirerRun = false
			e.mu.Unlock()
			if e.debugOn() {
				e.logger.Debug("expirer idle, stopping")
			}
			return
		}

		if e.fakeSuccess && !p.fakeDrop {
			e.queue.remove(p.addr, p.seq)
			e.mu.Unlock()

			now := time.Now()
			p.sink.success <- pingSuccess{Pkt: p.pkt, Send: p.send, Received: now, RTT: now.Sub(p.send), HopLimit: -1}
			continue
		}

		// Set before the unlock, so that a sooner push either was seen by the
		// peek above or sees what it has to be sooner than.
		expiry := p.expiry
		e.sleepUntil = expiry
		e.mu.Unlock()

		switch e.expiryTimer.sleepOrWake(e.ctx, time.Until(expiry), e.wake) {
		case sleepCanceled:
			return
		case sleepWoken:
			continue // a sooner expiry was pushed
		case sleepDone:
		}

		e.mu.Lock()
		// By pointer: a reply may have removed p during the sleep, and another
		// Ping may since have pushed an entry with the same address and
		// sequence, which has not expired.
		ok = e.removeOwned(p)
		hint := p.hint // written under mu, and by nobody once p is removed
		e.mu.Unlock()
		if !ok {
			continue
		}
		p.sink.failed <- pingFailed{Pkt: p.pkt, Send: p.send, Err: hint}
	}
}

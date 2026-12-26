package icmpengine

import (
	"sync/atomic"
	"time"
)

// Only for docs/experiments/slow-sends-calibration.md: how many sends waited longer than
// each limit, in every watchTick. Nothing is decided by it.

var slowLimits = [4]time.Duration{5 * time.Millisecond, 10 * time.Millisecond, 20 * time.Millisecond, 40 * time.Millisecond}

type slowCounts [len(slowLimits)]atomic.Uint32

func (c *slowCounts) count(waited time.Duration) {
	for i, limit := range slowLimits {
		if waited <= limit {
			return
		}
		c[i].Add(1)
	}
}

// logSlowSends logs the counts of each look that has any. Looks one after another have
// numbers one after another.
func (e *Engine) logSlowSends() {
	defer e.governorWG.Done()
	var timer sleepTimer
	defer timer.stop()
	for look := 0; timer.sleepOrWake(e.ctx, watchTick, nil) == sleepDone; look++ {
		var n [len(slowLimits)]uint32
		for i := range n {
			n[i] = e.slow[i].Swap(0)
		}
		if n[0] > 0 {
			e.logger.Debug("slow sends, sockets per family", "sockets", e.Sockets(), "look", look,
				"ms5", n[0], "ms10", n[1], "ms20", n[2], "ms40", n[3])
		}
	}
}

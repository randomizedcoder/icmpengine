package main

import (
	"fmt"
	"time"
)

// A run is open loop when the interval is above 0: each target is pinged
// once per interval whatever the RTT (as long as the reply comes back within
// the interval), so the offered rate is targets / interval. With interval 0
// it is closed loop: each target sends its next echo request as soon as the
// last one resolved, and the rate is whatever the engine and the path give.

// validateSchedule checks the target count and interval.
func validateSchedule(n int, interval time.Duration) error {
	if n <= 0 {
		return fmt.Errorf("target count %d, want at least 1", n)
	}
	if interval < 0 {
		return fmt.Errorf("negative interval %s", interval)
	}
	return nil
}

// offeredRate is the open-loop rate in echo requests per second, or 0 for a
// closed loop.
func offeredRate(n int, interval time.Duration) float64 {
	if interval <= 0 {
		return 0
	}
	return float64(n) / interval.Seconds()
}

// startOffset is when target i of n starts, from the start of the run. The
// starts are spread evenly over one interval so that the targets do not all
// send in the same instant; with a closed loop they all start at once.
func startOffset(i, n int, interval time.Duration) time.Duration {
	if interval <= 0 || n <= 0 {
		return 0
	}
	// Cannot overflow for intervals under 39 hours with up to 65,536 targets.
	return time.Duration(int64(interval) * int64(i) / int64(n))
}

// validateBurst checks the share of targets that ping all the time in a run with
// a burst, and the length of its bursts; 0 is a run without one, and 0 for one
// burst.
func validateBurst(pct int, period time.Duration) error {
	switch {
	case pct < 0 || pct > 100:
		return fmt.Errorf("burst: %d %% of the targets all the time, want 0 to 100", pct)
	case period < 0:
		return fmt.Errorf("burst: negative period %s", period)
	case period > 0 && pct == 0:
		return fmt.Errorf("burst: a period of %s, but no burst", period)
	}
	return nil
}

// span is a part of the measured time, from its start.
type span struct{ from, to time.Duration }

// activeSpans is when target i of n pings. With a burst, only pct percent of the
// targets (one at least) ping for the whole run, warm-up included, which is nil.
// The others do so in the middle third of the measured time, or, with a period, in
// every other one, the first being without them.
func activeSpans(i, n, pct int, period, measure time.Duration) []span {
	if pct == 0 || i < max(1, n*pct/100) {
		return nil
	}
	if period == 0 {
		return []span{{measure / 3, 2 * measure / 3}}
	}
	spans := []span{}
	for from := period; from < measure; from += 2 * period {
		spans = append(spans, span{from, min(from+period, measure)})
	}
	return spans
}

// nextPing is when the Ping after one that began at begin is due: count
// intervals later. Ping itself returns with the last reply, without waiting
// out the last interval, so without this the rate would rise as the RTT falls.
// A Ping that took longer than that is followed by the next at once, and what
// it missed is not made up. In a closed loop the next is always due.
func nextPing(begin time.Time, count int, interval time.Duration) time.Time {
	return begin.Add(time.Duration(count) * interval)
}

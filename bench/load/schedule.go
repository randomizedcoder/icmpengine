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

// Burst says when most targets do not ping.
type Burst struct {
	// Pct, if above 0, is the share of the targets that ping for the whole run; the
	// others do so only in the bursts. By default that is one, in the middle third of
	// the measured time.
	Pct int
	// Period, if above 0, makes that every other period of this length, the first being
	// without a burst.
	Period time.Duration
	// On and Off, if above 0, make cycles of a burst and the time without one after it.
	// The first burst starts with the measured time.
	On, Off time.Duration
}

func (b Burst) validate() error {
	switch {
	case b.Pct < 0 || b.Pct > 100:
		return fmt.Errorf("burst: %d %% of the targets all the time, want 0 to 100", b.Pct)
	case b.Period < 0 || b.On < 0 || b.Off < 0:
		return fmt.Errorf("burst: a negative time: period %s, on %s, off %s", b.Period, b.On, b.Off)
	case (b.On > 0) != (b.Off > 0):
		return fmt.Errorf("burst: on %s and off %s, want both or none", b.On, b.Off)
	case b.On > 0 && b.Period > 0:
		return fmt.Errorf("burst: a period of %s, or on %s and off %s, not both", b.Period, b.On, b.Off)
	case (b.Period > 0 || b.On > 0) && b.Pct == 0:
		return fmt.Errorf("burst: its times are given (period %s, on %s, off %s), but no share of the targets", b.Period, b.On, b.Off)
	}
	return nil
}

// span is a part of the measured time, from its start.
type span struct{ from, to time.Duration }

// activeSpans is when target i of n pings: nil for the whole run, warm-up included,
// which is what one target at least does.
func (b Burst) activeSpans(i, n int, measure time.Duration) []span {
	if b.Pct == 0 || i < max(1, n*b.Pct/100) {
		return nil
	}
	first, on, cycle := b.Period, b.Period, 2*b.Period
	switch {
	case b.On > 0:
		first, on, cycle = 0, b.On, b.On+b.Off
	case b.Period == 0:
		return []span{{measure / 3, 2 * measure / 3}}
	}
	spans := []span{}
	for from := first; from < measure; from += cycle {
		spans = append(spans, span{from, min(from+on, measure)})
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

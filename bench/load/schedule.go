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

// nextPing is when the Ping after one that began at begin is due: count
// intervals later. Ping itself returns with the last reply, without waiting
// out the last interval, so without this the rate would rise as the RTT falls.
// A Ping that took longer than that is followed by the next at once, and what
// it missed is not made up. In a closed loop the next is always due.
func nextPing(begin time.Time, count int, interval time.Duration) time.Time {
	return begin.Add(time.Duration(count) * interval)
}

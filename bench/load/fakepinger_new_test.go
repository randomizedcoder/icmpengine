//go:build !oldengine

package main

import (
	"time"

	"github.com/randomizedcoder/icmpengine"
)

// fakeDelayBucket is where fakePinger counts every read delay.
const fakeDelayBucket = 3

// ReadDelays makes fakePinger a readDelayer: one count per Ping.
func (f *fakePinger) ReadDelays() icmpengine.DelayHistogram {
	h := icmpengine.DelayHistogram{Bounds: make([]time.Duration, 22), Counts: make([]uint64, 23)}
	for i := range h.Bounds {
		h.Bounds[i] = time.Microsecond << i
	}
	h.Counts[fakeDelayBucket] = f.delays.Load()
	return h
}

// fakeWriteBucket is where fakePinger counts every write delay.
const fakeWriteBucket = 5

// WriteDelays makes fakePinger a writeDelayer: one count per Ping.
func (f *fakePinger) WriteDelays() icmpengine.DelayHistogram {
	h := icmpengine.DelayHistogram{Bounds: make([]time.Duration, 22), Counts: make([]uint64, 23)}
	for i := range h.Bounds {
		h.Bounds[i] = time.Microsecond << i
	}
	h.Counts[fakeWriteBucket] = f.delays.Load()
	return h
}

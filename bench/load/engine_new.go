//go:build !oldengine

package main

import (
	"time"

	"github.com/randomizedcoder/icmpengine"
)

// The engine features that older engines lack. build.sh builds with the
// oldengine tag (engine_old.go) when ENGINE_REF names an engine without them.

// kernelTimestamps returns the engine option for -kernel-timestamps.
func kernelTimestamps(on bool) ([]icmpengine.Option, error) {
	return []icmpengine.Option{icmpengine.WithKernelTimestamps(on)}, nil
}

// receiveBatch returns the engine option for -receive-batch; none for 0,
// which keeps the engine's default.
func receiveBatch(n int) ([]icmpengine.Option, error) {
	if n == 0 {
		return nil, nil
	}
	return []icmpengine.Option{icmpengine.WithReceiveBatch(n)}, nil
}

// readDelayer is an engine with a read-delay histogram.
type readDelayer interface {
	ReadDelays() icmpengine.DelayHistogram
}

// readDelays returns p's read-delay histogram, or ok false if it has none.
func readDelays(p any) (bounds []time.Duration, counts []uint64, ok bool) {
	r, ok := p.(readDelayer)
	if !ok {
		return nil, nil, false
	}
	h := r.ReadDelays()
	return h.Bounds, h.Counts, true
}

// writeDelayer is an engine with a write-delay histogram.
type writeDelayer interface {
	WriteDelays() icmpengine.DelayHistogram
}

// writeDelays returns p's write-delay histogram, or ok false if it has none.
func writeDelays(p any) (bounds []time.Duration, counts []uint64, ok bool) {
	r, ok := p.(writeDelayer)
	if !ok {
		return nil, nil, false
	}
	h := r.WriteDelays()
	return h.Bounds, h.Counts, true
}

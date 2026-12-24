//go:build oldengine

package main

import (
	"errors"
	"time"

	"github.com/randomizedcoder/icmpengine"
)

// kernelTimestamps: an engine before kernel timestamps times every reply
// when it is read, so only "on" (the default, which it ignores) is accepted.
func kernelTimestamps(on bool) ([]icmpengine.Option, error) {
	if !on {
		return nil, errors.New("-kernel-timestamps=false needs an engine with WithKernelTimestamps")
	}
	return nil, nil
}

// readDelays: an engine before kernel timestamps has no read delays.
func readDelays(any) (bounds []time.Duration, counts []uint64, ok bool) { return nil, nil, false }

// writeDelays: nor write delays.
func writeDelays(any) (bounds []time.Duration, counts []uint64, ok bool) { return nil, nil, false }

// receiveBatch: an engine before batching reads one reply at a time.
func receiveBatch(n int) ([]icmpengine.Option, error) {
	if n > 1 {
		return nil, errors.New("-receive-batch above 1 needs an engine with WithReceiveBatch")
	}
	return nil, nil
}

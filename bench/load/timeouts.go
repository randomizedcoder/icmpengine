package main

import (
	"fmt"
	"math/rand/v2"
	"strings"
	"time"
)

// parseTimeouts reads the comma-separated list of -timeouts. A value listed
// twice is twice as likely.
func parseTimeouts(s string) ([]time.Duration, error) {
	var out []time.Duration
	for f := range strings.SplitSeq(s, ",") {
		d, err := time.ParseDuration(strings.TrimSpace(f))
		if err != nil {
			return nil, fmt.Errorf("timeouts %q: %w", s, err)
		}
		if d <= 0 {
			return nil, fmt.Errorf("timeouts %q: %s is not above 0", s, d)
		}
		out = append(out, d)
	}
	return out, nil
}

// timeoutSeed makes every run choose alike, so that variants of the engine
// are given the same work.
const timeoutSeed = 0x1c3b9d5

// timeoutChoice picks which of n timeouts each Ping to one target gets.
type timeoutChoice struct {
	rng *rand.Rand // nil for one timeout
	n   int
}

func newTimeoutChoice(target, n int) timeoutChoice {
	if n < 2 {
		return timeoutChoice{n: n}
	}
	return timeoutChoice{n: n, rng: rand.New(rand.NewPCG(timeoutSeed, uint64(target)))} //nolint:gosec // repeatable load, not a secret; target >= 0
}

// next is the index of the timeout for the next Ping.
func (c timeoutChoice) next() int {
	if c.rng == nil {
		return 0
	}
	return c.rng.IntN(c.n)
}

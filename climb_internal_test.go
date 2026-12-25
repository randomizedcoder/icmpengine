package icmpengine

import (
	"testing"
	"time"
)

// TestClimbPolicy checks which tries the climbing policy makes and keeps. A try
// takes 5 samples: the one with the change in it, and a second to measure.
func TestClimbPolicy(t *testing.T) {
	const busy = 100_000 // replies per second
	const sec = time.Second
	// phase is a load: the replies per second with so many sockets, at the i-th
	// sample.
	type phase struct {
		took   time.Duration
		active int
		rate   func(i, sockets int) float64
	}
	// rates has the same rate all the time with 1, 2 and 4 sockets.
	rates := func(took time.Duration, one, two, four float64) phase {
		return phase{took, 1000, func(_, n int) float64 { return []float64{0, one, two, two, four}[n] }}
	}
	flat := func(took time.Duration, rate float64) phase { return rates(took, rate, rate, rate) }
	start := func(limit int, grownTo ...int) func() *climbPolicy {
		return func() *climbPolicy {
			p := newClimbPolicy(limit)
			for _, n := range grownTo {
				p.grow(n, busy)
			}
			return p
		}
	}
	// best has just found that 4 sockets are best, at a rate.
	best := func(rate float64) func() *climbPolicy {
		return func() *climbPolicy {
			p := start(4, 2, 4)()
			p.due, p.before = probeFirst, rate
			return p
		}
	}
	failed := func() *climbPolicy {
		p := start(4, 2)()
		p.before = busy
		p.growFailed()
		return p
	}
	type result struct {
		sockets, changes, most int
	}
	tests := []struct {
		description string
		policy      func() *climbPolicy
		phases      []phase
		expected    result
	}{
		{"positive: the rate doubles with each doubling", start(4), []phase{rates(10*sec, busy, 2*busy, 4*busy)}, result{4, 2, 4}},
		{"positive: it rises to 2 sockets, not beyond", start(4), []phase{rates(10*sec, busy, 2*busy, 2*busy)}, result{2, 3, 4}},
		{"positive: the load falls to a tenth", best(4 * busy), []phase{flat(5*sec, 4*busy), flat(10*sec, busy/10)}, result{1, 2, 4}},
		{"positive: the load ends", best(4 * busy), []phase{flat(5*sec, 4*busy), {5 * sec, 0, func(int, int) float64 { return 0 }}}, result{1, 2, 4}},
		{"negative: the rate stays the same", start(4), []phase{flat(10*sec, busy)}, result{1, 2, 2}},
		{"negative: more sockets make it slower", start(4), []phase{rates(10*sec, busy, 0.9*busy, 0.8*busy)}, result{1, 2, 2}},
		{"negative: fewer than 1,000 replies a second", start(4), []phase{rates(60*sec, 500, 990, 990)}, result{1, 0, 1}},
		{"boundary: a gain of exactly 5 %", start(2), []phase{rates(10*sec, busy, 1.05*busy, 0)}, result{2, 1, 2}},
		{"boundary: a gain of just below 5 %", start(2), []phase{rates(10*sec, busy, 1.05*busy-4, 0)}, result{1, 2, 2}},
		{"boundary: a loss of just below 2 % with fewer", best(busy), []phase{rates(35*sec, busy/2, 0.98*busy+4, busy)}, result{2, 3, 4}},
		{"boundary: a loss of exactly 2 % with fewer", best(busy), []phase{rates(35*sec, busy/2, 0.98*busy, busy)}, result{4, 2, 4}},
		{"boundary: at the maximum, only fewer are tried", best(4 * busy), []phase{rates(5*time.Minute, busy, 2*busy, 4*busy)}, result{4, 8, 4}},
		{"boundary: 3 addresses", start(4), []phase{{10 * sec, 3, func(_, n int) float64 { return float64(n) * busy }}}, result{1, 0, 1}},
		{"boundary: 4 addresses", start(4), []phase{{10 * sec, 4, func(_, n int) float64 { return float64(n) * busy }}}, result{2, 1, 2}},
		{"corner: the maximum is 3", start(3), []phase{{10 * sec, 1000, func(_, n int) float64 { return float64(n) * busy }}}, result{3, 2, 3}},
		{"corner: the rate swings by 3 %, for 100 samples", start(4), []phase{{25 * sec, 1000, func(i, _ int) float64 { return busy * (1 + 0.03*float64(i*7%3-1)) }}}, result{1, 2, 2}},
		// Without the jump, 2 sockets would seem to have doubled the rate.
		{"corner: the load doubles during a try, which is void", start(4), []phase{flat(1750*time.Millisecond, busy), flat(250*time.Millisecond, 2*busy)}, result{1, 2, 2}},
		{"corner: and the next comes a second later", start(4), []phase{flat(1750*time.Millisecond, busy), flat(1500*time.Millisecond, 2*busy)}, result{2, 3, 2}},
		{"corner: after 6 wrong tries the next is after 16 minutes", start(4), []phase{flat(wrongClimbs(6)+16*time.Minute-sec, busy)}, result{1, 12, 2}},
		{"corner: not later than that", start(4), []phase{flat(wrongClimbs(6)+16*time.Minute+2*sec, busy)}, result{1, 14, 2}},
		{"corner: nor after the 7th", start(4), []phase{flat(wrongClimbs(7)+16*time.Minute+2*sec, busy)}, result{1, 16, 2}},
		{"corner: another load is climbed at once after wrong tries", start(4), []phase{flat(wrongClimbs(6), busy), rates(4*sec, 2*busy, 4*busy, 4*busy)}, result{2, 15, 4}},
		{"corner: no replies at all", start(4), []phase{flat(60*sec, 0)}, result{1, 0, 1}},
		{"corner: 59 s after a failure to grow", failed, []phase{flat(59*sec, busy)}, result{1, 0, 1}},
		{"corner: 60 s after a failure to grow", failed, []phase{flat(60*sec, busy)}, result{2, 1, 2}},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			p := tc.policy()
			got := result{p.sockets, 0, p.sockets}
			for _, ph := range tc.phases {
				for i := range int(ph.took / governorTick) {
					next := p.next(pressureSample{
						interval: governorTick, active: ph.active,
						replies: uint64(ph.rate(i, got.sockets)*governorTick.Seconds() + 0.5),
						packets: uint64(i%7) * busy, // which it must not look at
					})
					if next != got.sockets {
						got.changes++
						t.Logf("%v: %d to %d", time.Duration(i+1)*governorTick, got.sockets, next)
					}
					got.sockets, got.most = next, max(got.most, next)
					if again := p.next(pressureSample{replies: 1}); again != next {
						t.Fatalf("a sample over no time changed %d sockets to %d", next, again)
					}
				}
			}
			if got != tc.expected {
				t.Errorf("%+v, want %+v", got, tc.expected)
			}
		})
	}
}

// wrongClimbs returns when the n-th wrong try of a steady load has been undone.
func wrongClimbs(n int) time.Duration {
	const try = climbWindow + governorTick
	d := climbWindow + try
	for i := range n - 1 {
		d += min(probeFirst<<i, probeMost) + governorTick + try // each change takes a sample
	}
	return d
}

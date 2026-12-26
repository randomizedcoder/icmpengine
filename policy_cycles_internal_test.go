package icmpengine

import (
	"slices"
	"testing"
	"time"
)

// firstPulse is what a burst can begin with, by the time since: replies that fill the
// buffer of 1 socket to 90 % within 250 ms, but do not overflow it. It is seen before any
// sample has the rate of the burst.
func firstPulse(since time.Duration) float64 {
	if since >= 0 && since < 250*time.Millisecond {
		return 150_000
	}
	return 0
}

// TestPolicyGrowthRate checks which packet rate a growth has, as it is undone when the rate
// has been below half of that for 10 s. The maximum is 4 sockets.
func TestPolicyGrowthRate(t *testing.T) {
	const (
		tick  = governorTick
		sec   = time.Second
		light = 25_000
		burst = 250_000
	)
	type step func(p *policy)
	sample := func(rate float64, d time.Duration) step {
		return func(p *policy) {
			for range d / tick {
				p.next(pressureSample{interval: tick, active: 1000, packets: uint64(rate * tick.Seconds()), sendQueue: float64(p.sockets)})
			}
		}
	}
	full := step(func(p *policy) { p.looked(bufferLook{fill: 0.3, used: 8 << 20, known: true}, 1000) })
	settled := step(func(p *policy) { p.looked(bufferLook{known: true}, 1000) })
	pressed := func(rate float64) step { // for 2 samples
		return func(p *policy) {
			for range growSamples {
				p.next(pressureSample{interval: tick, active: 1000, packets: uint64(rate * tick.Seconds()), sendQueue: 1000})
			}
		}
	}
	failed := step(func(p *policy) { p.growFailed() })
	type result struct {
		sockets int
		rates   []float64 // of the growths not undone
	}
	tests := []struct {
		description string
		steps       []step
		expected    result
	}{
		{"positive: a burst, then the light load for 10 s", []step{sample(light, sec), full, sample(burst, 10*sec), sample(light, 10*sec)}, result{1, nil}},
		{"positive: 1 to 2 to 4 within one sample, then the light load for 20 s", []step{sample(light, sec), full, settled, full, sample(burst, 20*sec), sample(light, 20*sec)}, result{1, nil}},
		{"positive: back from 2 to 4 at the light load, then a burst", []step{sample(light, sec), full, settled, full, sample(light, 30*sec), full, sample(burst, 5*sec), sample(light, 10*sec)}, result{2, []float64{light}}},
		{"negative: the rate stays the same for 29 s", []step{sample(light, sec), full, sample(light, 29*sec)}, result{2, []float64{light}}},
		{"negative: grown by the standing queue", []step{pressed(100_000), sample(burst, sec), sample(60_000, 10*sec)}, result{2, []float64{100_000}}},
		{"boundary: exactly half of the second sample for 10 s", []step{sample(light, sec), full, sample(burst, 2*tick), sample(burst/2, 10*sec)}, result{2, []float64{burst}}},
		{"boundary: just below half of it", []step{sample(light, sec), full, sample(burst, 2*tick), sample(burst/2-4, 10*sec)}, result{1, nil}},
		{"boundary: the light load for one sample less than 10 s", []step{sample(light, sec), full, sample(burst, 2*tick), sample(light, 10*sec-tick)}, result{2, []float64{burst}}},
		{"boundary: the burst ends in the first sample", []step{sample(light, sec), full, sample(burst, tick), sample(light, 5*sec)}, result{2, []float64{light}}},
		{"corner: the first sample was only partly after it", []step{sample(light, sec), full, sample(140_000, tick), sample(burst, 5*sec)}, result{2, []float64{burst}}},
		{"corner: only one sample counts", []step{sample(light, sec), full, sample(burst, 2*tick), sample(2*burst, 5*sec)}, result{2, []float64{burst}}},
		{"corner: the second sample is lower", []step{sample(100_000, sec), full, sample(80_000, 2*tick)}, result{2, []float64{100_000}}},
		{"corner: undone before its second sample", []step{pressed(100_000), settled, full, sample(burst, tick), func(p *policy) { p.undo() }, sample(burst, sec)}, result{2, []float64{100_000}}},
		{"corner: the sockets could not be opened", []step{sample(light, sec), full, failed, sample(burst, sec)}, result{1, nil}},
		{"corner: a peak of 500 ms, then a steady load for 10 s", []step{sample(100_000, sec), full, sample(burst, 2*tick), sample(100_000, 10*sec)}, result{1, nil}},
		{"corner: and the next pulse", []step{sample(100_000, sec), full, sample(burst, 2*tick), sample(100_000, 10*sec), full, sample(100_000, 20*sec)}, result{2, []float64{100_000}}},
		{"corner: nothing is sent after it", []step{sample(light, sec), full, func(p *policy) {
			for range 2 {
				p.next(pressureSample{interval: governorIdle})
			}
		}}, result{2, []float64{light}}},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			p := newPolicy(4)
			for _, s := range tc.steps {
				s(p)
			}
			rates := make([]float64, 0, p.depth)
			for _, g := range p.grown[:p.depth] {
				rates = append(rates, g.rate)
			}
			if p.sockets != tc.expected.sockets || !slices.Equal(rates, tc.expected.rates) {
				t.Errorf("%d sockets, grown at %v; want %+v", p.sockets, rates, tc.expected)
			}
		})
	}
}

// TestPolicyCycles plays bursts and light loads in turns, as row S3 of the load test does,
// in the real governor and synctest's time. Every burst must have more than 1 socket within
// the time of its row and 4 within 5 s, and nothing may be dropped.
func TestPolicyCycles(t *testing.T) {
	const (
		second = time.Second
		lead   = 10*second + 70*time.Millisecond // light load before the first burst
		never  = time.Hour
	)
	tests := []struct {
		description string
		targets     int
		within      time.Duration // more than 1 socket this long after a burst began, at most
		on, off     time.Duration
		cycles      int
		pulse, rest bool // a burst begins with firstPulse; no Pings between bursts
		late        time.Duration
		down        time.Duration // back at 1 socket this long after each burst, at most
		changes     int           // in a cycle, at most
		expected    int           // sockets at the end of each cycle
	}{
		{"positive: 3 cycles of 60 and 60 s", 1000, 2 * second, 60 * second, 60 * second, 3, true, false, 0, 25 * second, 6, 1},
		{"positive: 20 cycles", 1000, 2 * second, 60 * second, 60 * second, 20, true, false, 0, 25 * second, 6, 1},
		{"positive: without the pulse", 1000, 2 * second, 60 * second, 60 * second, 3, false, false, 0, 25 * second, 6, 1},
		{"negative: no burst for 10 minutes", 1000, 2 * second, 0, 200 * second, 3, false, false, 0, never, 0, 1},
		{"boundary: a light load of 25 s", 1000, 2 * second, 60 * second, 25 * second, 3, true, false, 0, 25 * second, 6, 1},
		{"boundary: of 15 s", 1000, 2 * second, 60 * second, 15 * second, 3, true, false, 0, never, 6, 2},
		{"corner: 30 cycles of 10 and 10 s", 1000, 2 * second, 10 * second, 10 * second, 30, true, false, 0, never, 4, 0},
		{"corner: 3 cycles of 300 and 300 s", 1000, 2 * second, 300 * second, 300 * second, 3, true, false, 0, 25 * second, 10, 1},
		{"corner: no Pings between the bursts", 1000, 2 * second, 60 * second, 60 * second, 3, true, true, 0, 25 * second, 6, 1},
		{"positive: 20 cycles, 10,000 targets, which wait too long to be sent", 10_000, 100 * time.Millisecond, 60 * second, 60 * second, 20, false, false, 0, 25 * second, 6, 1},
		{"corner: the same, with no Pings between the bursts", 10_000, 100 * time.Millisecond, 60 * second, 60 * second, 3, false, true, 0, 25 * second, 6, 1},
		{"corner: each look comes 30 ms late", 1000, 2 * second, 60 * second, 60 * second, 3, true, false, 30 * time.Millisecond, 25 * second, 6, 1},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			cycle := tc.on + tc.off
			inBurst := func(at time.Duration) bool { return at >= lead && (at-lead)%cycle < tc.on }
			load := modelLoad{
				active: tc.targets,
				offers: func(at time.Duration) float64 {
					switch {
					case inBurst(at):
						return 400_000
					case tc.rest:
						return 0
					}
					return 25_000
				},
				wait: func(at time.Duration) float64 { // as in TestPolicyLoads
					if !inBurst(at) && !tc.rest && at%(40*time.Millisecond) < 8*time.Millisecond {
						return 60
					}
					return 0
				},
				pulse: func(at time.Duration) float64 {
					if tc.pulse && inBurst(at) {
						return firstPulse((at - lead) % cycle)
					}
					return 0
				},
				late: tc.late,
			}
			if tc.rest {
				load.rest = func(at time.Duration) bool { return !inBurst(at) }
			}
			last, changes := 1, 0
			_, dropped := playLoad(t, load, false, lead+time.Duration(tc.cycles)*cycle, func(at time.Duration, n int) {
				if n != last {
					t.Logf("%v: %d to %d", at-lead, last, n)
					last = n
					changes++
				}
				if at < lead {
					return
				}
				i, in := (at-lead)/cycle, (at-lead)%cycle
				switch {
				case tc.on > 0 && in == tc.within && n < 2:
					t.Errorf("cycle %d: still 1 socket after %v", i, tc.within)
				case tc.on > 0 && in == 5*second && n < 4:
					t.Errorf("cycle %d: %d sockets after 5 s", i, n)
				}
				if back := tc.on + tc.down; (in == back || back == cycle && in == cycle-modelStep) && n > 1 {
					t.Errorf("cycle %d: still %d sockets %v after the burst", i, n, tc.down)
				}
				if in == cycle-modelStep {
					if tc.expected > 0 && n != tc.expected {
						t.Errorf("cycle %d: %d sockets at its end, want %d", i, n, tc.expected)
					}
					if changes > tc.changes {
						t.Errorf("cycle %d: %d changes, want at most %d", i, changes, tc.changes)
					}
					changes = 0
				}
			})
			if dropped != 0 {
				t.Errorf("%d replies dropped", dropped)
			}
		})
	}
}

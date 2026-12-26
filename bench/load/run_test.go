package main

import (
	"context"
	"errors"
	"math"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/randomizedcoder/icmpengine"
)

// fakePinger answers every Ping after 1 ms with count replies of a fixed
// RTT, or count failures for dead targets. Each Ping adds one rejected and
// one late reply, so the runner's window on those counters can be checked.
type fakePinger struct {
	rtt      time.Duration
	dead     netip.Prefix
	err      error
	hang     bool // wait for the runner to cancel, then report count replies
	pings    atomic.Uint64
	rejected atomic.Uint64
	late     atomic.Uint64
	opts     sync.Map      // address and first option's place -> times used: which timeouts the runner chose
	delays   atomic.Uint64 // read delays, all in one bucket (fakepinger_new_test.go)
}

func (f *fakePinger) Ping(ctx context.Context, addr netip.Addr, count int, _ time.Duration, opts ...icmpengine.PingOption) (icmpengine.Result, error) {
	f.pings.Add(1)
	if len(opts) > 0 {
		f.opts.Store(usedOpts{addr, &opts[0]}, true)
	}
	f.rejected.Add(1)
	f.late.Add(1)
	f.delays.Add(1)
	if f.err != nil {
		return icmpengine.Result{}, f.err
	}
	if f.hang {
		<-ctx.Done()
		r := icmpengine.Result{IP: addr, Count: count, Successes: count}
		for range count {
			r.RTTs = append(r.RTTs, f.rtt)
		}
		return r, ctx.Err()
	}
	select {
	case <-time.After(time.Millisecond):
	case <-ctx.Done():
		return icmpengine.Result{}, ctx.Err()
	}
	if f.dead.IsValid() && f.dead.Contains(addr) {
		return icmpengine.Result{IP: addr, Count: count, Failures: count}, nil
	}
	r := icmpengine.Result{IP: addr, Count: count, Successes: count}
	for range count {
		r.RTTs = append(r.RTTs, f.rtt)
	}
	return r, nil
}

// usedOpts is one Ping's target and options. Options cannot be read, but the
// runner makes one set per timeout, so where they are tells them apart.
type usedOpts struct {
	addr netip.Addr
	opts *icmpengine.PingOption
}

// optsPerTarget is how many different sets of options each target got.
func (f *fakePinger) optsPerTarget() map[netip.Addr]int {
	n := map[netip.Addr]int{}
	f.opts.Range(func(k, _ any) bool { n[k.(usedOpts).addr]++; return true })
	return n
}

func (f *fakePinger) RejectedReplies() uint64 { return f.rejected.Load() }
func (f *fakePinger) LateReplies() uint64     { return f.late.Load() }

// plainPinger is an engine with only the Pinger methods, as before late and
// read-delay counters.
type plainPinger struct{ f *fakePinger }

func (p plainPinger) Ping(ctx context.Context, addr netip.Addr, count int, iv time.Duration, opts ...icmpengine.PingOption) (icmpengine.Result, error) {
	return p.f.Ping(ctx, addr, count, iv, opts...)
}
func (p plainPinger) RejectedReplies() uint64 { return p.f.RejectedReplies() }

// near says whether a is within frac of b. Prorated packet counts and
// whole-Ping event counts differ by the Pings at the window's edges.
func near(a, b uint64, frac float64) bool {
	return math.Abs(float64(a)-float64(b)) <= frac*float64(max(a, b))
}

func TestWindowShare(t *testing.T) {
	base := time.Unix(1000, 0)
	at := func(ms int) time.Time { return base.Add(time.Duration(ms) * time.Millisecond) }
	w0, w1 := at(1000), at(2000)
	tests := []struct {
		description string
		start, end  time.Time
		expected    float64
	}{
		{description: "positive: Ping inside the window counts whole", start: at(1200), end: at(1300), expected: 1},
		{description: "positive: half of the Ping in the window", start: at(500), end: at(1500), expected: 0.5},
		{description: "positive: Ping longer than the window", start: at(0), end: at(4000), expected: 0.25},
		{description: "boundary: Ping exactly the window", start: w0, end: w1, expected: 1},
		{description: "negative: Ping before the window", start: at(0), end: at(1000), expected: 0},
		{description: "negative: Ping after the window", start: at(2000), end: at(3000), expected: 0},
		{description: "corner: Ping of no duration inside", start: at(1500), end: at(1500), expected: 1},
		{description: "corner: Ping of no duration at the window's end is outside", start: w1, end: w1, expected: 0},
		{description: "corner: Ping of no duration at the window's start is inside", start: w0, end: w0, expected: 1},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			if got := windowShare(tt.start, tt.end, w0, w1); math.Abs(got-tt.expected) > 1e-9 {
				t.Errorf("got %g, expected %g", got, tt.expected)
			}
		})
	}
}

func TestSpread(t *testing.T) {
	origin := time.Unix(1000, 0)
	at := func(ms int) time.Time { return origin.Add(time.Duration(ms) * time.Millisecond) }
	tests := []struct {
		description string
		start, end  time.Time
		expected    map[int]float64
	}{
		{description: "positive: 0.5 s to 2.5 s", start: at(500), end: at(2500), expected: map[int]float64{0: 0.25, 1: 0.5, 2: 0.25}},
		{description: "positive: inside one second", start: at(1100), end: at(1900), expected: map[int]float64{1: 1}},
		{description: "boundary: exactly one second", start: at(1000), end: at(2000), expected: map[int]float64{1: 1}},
		{description: "corner: no duration", start: at(3500), end: at(3500), expected: map[int]float64{3: 1}},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			got := spread(origin, tt.start, tt.end)
			for sec, want := range tt.expected {
				if math.Abs(got[sec]-want) > 1e-9 {
					t.Errorf("second %d: %g, expected %g (all: %v)", sec, got[sec], want, got)
				}
			}
			var sum float64
			for _, v := range got {
				sum += v
			}
			if math.Abs(sum-1) > 1e-9 {
				t.Errorf("shares sum to %g, expected 1 (%v)", sum, got)
			}
		})
	}
}

func TestRun(t *testing.T) {
	live := netip.MustParsePrefix("10.20.0.0/16")
	dead := netip.MustParsePrefix("10.21.0.0/16")
	targets := func(n, deadPct int) []Target {
		tg, err := buildTargets([]netip.Prefix{live}, dead, n, deadPct, 4)
		if err != nil {
			t.Fatal(err)
		}
		return tg
	}
	const rtt = 150 * time.Microsecond
	errTransient := errors.New("transient")
	tests := []struct {
		description string
		pinger      *fakePinger
		plain       bool // hide the counters an older engine lacks
		cfg         RunConfig
		expectedErr bool
		check       func(t *testing.T, s Summary, f *fakePinger)
	}{
		{
			description: "positive: live targets, every packet answered, RTT recorded",
			pinger:      &fakePinger{rtt: rtt},
			cfg:         RunConfig{Targets: targets(10, 0), Count: 5, Timeouts: []time.Duration{time.Second}},
			check: func(t *testing.T, s Summary, _ *fakePinger) {
				if s.Live.Packets == 0 || s.Live.OK != s.Live.Packets || s.LiveSuccessPct != 100 {
					t.Errorf("live %+v, success %g %%; expected all answered", s.Live, s.LiveSuccessPct)
				}
				if math.Abs(s.RTT.P50-150) > 1.5 || !near(s.RTT.N, s.Live.OK, 0.02) {
					t.Errorf("rtt %+v, expected p50 150 us over about %d replies", s.RTT, s.Live.OK)
				}
				if s.SentPerS <= 0 || s.Live.Impossible != 0 || s.BelowFloor != nil {
					t.Errorf("sent/s %g, impossible %d", s.SentPerS, s.Live.Impossible)
				}
				if !near(s.Live.Packets, uint64(s.Count)*s.Live.Pings, 0.02) {
					t.Errorf("%d packets in %d pings of %d", s.Live.Packets, s.Live.Pings, s.Count)
				}
			},
		},
		{
			description: "positive: dead targets counted apart and never answered",
			pinger:      &fakePinger{rtt: rtt, dead: dead},
			cfg:         RunConfig{Targets: targets(10, 50), Count: 5, Timeouts: []time.Duration{time.Second}},
			check: func(t *testing.T, s Summary, _ *fakePinger) {
				if s.Dead.Packets == 0 || s.Dead.OK != 0 || s.Dead.Failed != s.Dead.Packets {
					t.Errorf("dead %+v, expected all failed", s.Dead)
				}
				if s.LiveSuccessPct != 100 {
					t.Errorf("live success %g %%, expected 100", s.LiveSuccessPct)
				}
			},
		},
		{
			description: "positive: rejected and late replies counted in the measured time only",
			pinger:      &fakePinger{rtt: rtt},
			cfg:         RunConfig{Targets: targets(4, 0), Count: 1, Timeouts: []time.Duration{time.Second}},
			check: func(t *testing.T, s Summary, f *fakePinger) {
				if s.RejectedReplies == 0 || s.RejectedReplies >= f.rejected.Load() {
					t.Errorf("rejected %d of %d in all, expected some but not those of the warm-up", s.RejectedReplies, f.rejected.Load())
				}
				if s.LateReplies == 0 || s.LateReplies >= f.late.Load() {
					t.Errorf("late %d of %d in all, expected some but not those of the warm-up", s.LateReplies, f.late.Load())
				}
			},
		},
		{
			description: "positive: read delays counted in the measured time only",
			pinger:      &fakePinger{rtt: rtt},
			cfg:         RunConfig{Targets: targets(4, 0), Count: 1, Timeouts: []time.Duration{time.Second}},
			check: func(t *testing.T, s Summary, f *fakePinger) {
				rd := s.ReadDelay
				if rd == nil || rd.N == 0 || rd.N >= f.delays.Load() || rd.Counts[fakeDelayBucket] != rd.N {
					t.Errorf("read delay %+v of %d in all, expected some, all in bucket %d, but not those of the warm-up", rd, f.delays.Load(), fakeDelayBucket)
				}
				wd := s.WriteDelay
				if wd == nil || wd.N == 0 || wd.N >= f.delays.Load() || wd.Counts[fakeWriteBucket] != wd.N {
					t.Errorf("write delay %+v of %d in all, expected some, all in bucket %d, but not those of the warm-up", wd, f.delays.Load(), fakeWriteBucket)
				}
			},
		},
		{
			description: "negative: an engine without the newer counters reports none",
			pinger:      &fakePinger{rtt: rtt},
			plain:       true,
			cfg:         RunConfig{Targets: targets(4, 0), Count: 1, Timeouts: []time.Duration{time.Second}},
			check: func(t *testing.T, s Summary, _ *fakePinger) {
				if s.ReadDelay != nil || s.WriteDelay != nil || s.LateReplies != 0 || s.RejectedReplies == 0 {
					t.Errorf("read delay %+v, late %d, rejected %d; expected no read delay, no late, some rejected", s.ReadDelay, s.LateReplies, s.RejectedReplies)
				}
			},
		},
		{
			description: "positive: open loop starts are spread over the interval",
			pinger:      &fakePinger{rtt: rtt},
			cfg:         RunConfig{Targets: targets(4, 0), Count: 1, Timeouts: []time.Duration{time.Second}, Interval: 20 * time.Millisecond},
			check: func(t *testing.T, s Summary, _ *fakePinger) {
				if s.Offered != 200 || s.Live.Pings == 0 {
					t.Errorf("offered %g, pings %d; expected 200 a second offered and some pings", s.Offered, s.Live.Pings)
				}
			},
		},
		{
			// The Pings take 1 ms, not the 50 ms that their 5 intervals do.
			description: "corner: open loop sends at the offered rate however soon the replies come",
			pinger:      &fakePinger{rtt: rtt},
			cfg:         RunConfig{Targets: targets(50, 0), Count: 5, Timeouts: []time.Duration{time.Second}, Interval: 10 * time.Millisecond},
			check: func(t *testing.T, s Summary, _ *fakePinger) {
				if s.Offered != 5000 || s.SentPerS > 1.25*s.Offered || s.SentPerS < 0.5*s.Offered {
					t.Errorf("%g a second offered, %g sent; expected 5000 offered and about as many sent", s.Offered, s.SentPerS)
				}
			},
		},
		{
			description: "positive: a burst: 1 of 10 targets all the time, the others for a third of it",
			pinger:      &fakePinger{rtt: rtt},
			cfg:         RunConfig{Targets: targets(10, 0), Count: 1, Timeouts: []time.Duration{time.Second}, Interval: 10 * time.Millisecond, Burst: Burst{Pct: 10}},
			check: func(t *testing.T, s Summary, _ *fakePinger) {
				if s.SentPerS < 250 || s.SentPerS > 550 {
					t.Errorf("%g a second sent; expected about 400 of the 1000 that all targets send", s.SentPerS)
				}
				if s.Sockets != nil {
					t.Errorf("sockets %+v of an engine that does not tell", s.Sockets)
				}
			},
		},
		{
			description: "positive: several bursts: the others ping in every other fifth",
			pinger:      &fakePinger{rtt: rtt},
			cfg:         RunConfig{Targets: targets(10, 0), Count: 1, Timeouts: []time.Duration{time.Second}, Interval: 10 * time.Millisecond, Burst: Burst{Pct: 10, Period: 60 * time.Millisecond}},
			check: func(t *testing.T, s Summary, _ *fakePinger) {
				if s.SentPerS < 300 || s.SentPerS > 650 {
					t.Errorf("%g a second sent; expected about 460 of the 1000 that all targets send", s.SentPerS)
				}
			},
		},
		{
			description: "corner: Pings the runner cancels keep their packets and are not errors",
			pinger:      &fakePinger{rtt: rtt, hang: true},
			cfg:         RunConfig{Targets: targets(4, 0), Count: 10, Timeouts: []time.Duration{10 * time.Millisecond}, Grace: 50 * time.Millisecond},
			check: func(t *testing.T, s Summary, _ *fakePinger) {
				if s.Live.Packets == 0 || s.Live.PingErrors != 0 || s.Live.Pings != 0 {
					t.Errorf("packets %d, ping errors %d, whole pings %d; expected packets, no errors, no whole pings",
						s.Live.Packets, s.Live.PingErrors, s.Live.Pings)
				}
			},
		},
		{
			description: "positive: several timeouts at once, every target gets all of them",
			pinger:      &fakePinger{rtt: rtt},
			cfg:         RunConfig{Targets: targets(8, 0), Count: 1, Timeouts: []time.Duration{time.Second, 2 * time.Second, 3 * time.Second}},
			check: func(t *testing.T, s Summary, f *fakePinger) {
				for a, n := range f.optsPerTarget() {
					if n != 3 {
						t.Errorf("target %s got %d different timeouts, expected 3", a, n)
					}
				}
				if s.TimeoutMS != 0 || !slices.Equal(s.TimeoutsMS, []int64{1000, 2000, 3000}) {
					t.Errorf("timeout_ms %d, timeouts_ms %v", s.TimeoutMS, s.TimeoutsMS)
				}
			},
		},
		{
			description: "boundary: one timeout, reported as one",
			pinger:      &fakePinger{rtt: rtt},
			cfg:         RunConfig{Targets: targets(2, 0), Count: 1, Timeouts: []time.Duration{time.Second}},
			check: func(t *testing.T, s Summary, f *fakePinger) {
				for a, n := range f.optsPerTarget() {
					if n != 1 {
						t.Errorf("target %s got %d different timeouts, expected 1", a, n)
					}
				}
				if s.TimeoutMS != 1000 || s.TimeoutsMS != nil {
					t.Errorf("timeout_ms %d, timeouts_ms %v", s.TimeoutMS, s.TimeoutsMS)
				}
			},
		},
		{
			description: "negative: no timeout",
			pinger:      &fakePinger{},
			cfg:         RunConfig{Targets: targets(2, 0), Count: 1},
			expectedErr: true,
		},
		{
			description: "boundary: no warm-up still counts",
			pinger:      &fakePinger{rtt: rtt},
			cfg:         RunConfig{Targets: targets(2, 0), Count: 1, Timeouts: []time.Duration{time.Second}, Warmup: -1},
			check: func(t *testing.T, s Summary, _ *fakePinger) {
				if s.Live.OK == 0 {
					t.Error("nothing counted")
				}
			},
		},
		{
			description: "negative: no targets",
			pinger:      &fakePinger{},
			cfg:         RunConfig{Count: 1, Timeouts: []time.Duration{time.Second}},
			expectedErr: true,
		},
		{
			description: "corner: a floor above the RTT makes every reply impossible",
			pinger:      &fakePinger{rtt: rtt},
			cfg: RunConfig{Targets: targets(8, 0), Count: 2, Timeouts: []time.Duration{time.Second},
				Floors: [mixBands]time.Duration{time.Millisecond, time.Millisecond, time.Millisecond, time.Millisecond, time.Millisecond, time.Millisecond, time.Millisecond, time.Millisecond}},
			check: func(t *testing.T, s Summary, _ *fakePinger) {
				if s.Live.Impossible == 0 || s.Live.Impossible != s.RTT.N {
					t.Errorf("impossible %d of %d replies, expected all", s.Live.Impossible, s.RTT.N)
				}
				// 150 us against a floor of 1 ms.
				if b := s.BelowFloor; b == nil || b.N != s.Live.Impossible || math.Abs(b.P50-850) > 8.5 {
					t.Errorf("below the floor by %+v, expected 850 us for all", b)
				}
			},
		},
		{
			description: "corner: engine closed, workers stop at once",
			pinger:      &fakePinger{err: icmpengine.ErrNotStarted},
			cfg:         RunConfig{Targets: targets(5, 0), Count: 1, Timeouts: []time.Duration{time.Second}},
			check: func(t *testing.T, s Summary, f *fakePinger) {
				if f.pings.Load() != 5 || s.Live.Packets != 0 {
					t.Errorf("%d pings, %d packets; expected one ping per target and none counted", f.pings.Load(), s.Live.Packets)
				}
			},
		},
		{
			description: "corner: a failing Ping backs off instead of spinning",
			pinger:      &fakePinger{err: errTransient},
			cfg:         RunConfig{Targets: targets(2, 0), Count: 1, Timeouts: []time.Duration{time.Second}},
			check: func(t *testing.T, _ Summary, f *fakePinger) {
				// 350 ms at one try per 10 ms, two targets.
				if n := f.pings.Load(); n > 2*(350/10+2) {
					t.Errorf("%d pings, expected at most %d", n, 2*(350/10+2))
				}
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			cfg := tt.cfg
			switch cfg.Warmup {
			case 0:
				cfg.Warmup = 50 * time.Millisecond
			case -1:
				cfg.Warmup = 0
			}
			cfg.Measure = 300 * time.Millisecond
			start := time.Now()
			var p Pinger = tt.pinger
			if tt.plain {
				p = plainPinger{tt.pinger}
			}
			s, err := Run(context.Background(), p, cfg)
			if (err != nil) != tt.expectedErr {
				t.Fatalf("error = %v, expected error %t", err, tt.expectedErr)
			}
			if err != nil {
				return
			}
			if took := time.Since(start); took > 3*time.Second {
				t.Errorf("run took %s", took)
			}
			tt.check(t, s, tt.pinger)
		})
	}
}

// TestRunWithEngine drives the real engine in fake-success mode: no sockets.
func TestRunWithEngine(t *testing.T) {
	tests := []struct {
		description string
		closeAfter  time.Duration
		check       func(t *testing.T, s Summary, took time.Duration)
	}{
		{
			description: "positive: replies counted, one RTT for each",
			check: func(t *testing.T, s Summary, _ time.Duration) {
				if s.Live.OK == 0 || s.LiveSuccessPct != 100 {
					t.Errorf("live %+v, success %g %%", s.Live, s.LiveSuccessPct)
				}
				if !near(s.RTT.N, s.Live.OK, 0.02) || s.RTT.P50 <= 0 {
					t.Errorf("rtt %+v for %d replies, expected about one RTT each, above 0", s.RTT, s.Live.OK)
				}
			},
		},
		{
			description: "corner: Close in the measured time stops every worker",
			closeAfter:  100 * time.Millisecond,
			check: func(t *testing.T, s Summary, took time.Duration) {
				if took < 340*time.Millisecond {
					t.Errorf("run returned after %s, expected it to last the full 350 ms after Close", took)
				}
				if s.CloseSeconds <= 0 || s.CloseSeconds > 1 || s.CloseError != "" {
					t.Errorf("close took %g s, error %q", s.CloseSeconds, s.CloseError)
				}

			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			eng, err := icmpengine.New(icmpengine.WithFakeSuccess(true), icmpengine.WithTimeout(2*time.Millisecond))
			if err != nil {
				t.Fatal(err)
			}
			if err := eng.Start(context.Background()); err != nil {
				t.Fatal(err)
			}
			defer func() { _ = eng.Close() }()
			tg, err := buildTargets([]netip.Prefix{netip.MustParsePrefix("10.20.0.0/16")}, netip.Prefix{}, 20, 0, 4)
			if err != nil {
				t.Fatal(err)
			}
			began := time.Now()
			s, err := Run(context.Background(), eng, RunConfig{
				Targets: tg, Count: 10, Timeouts: []time.Duration{2 * time.Millisecond}, Payload: 56,
				Warmup: 50 * time.Millisecond, Measure: 300 * time.Millisecond,
				CloseAfter: tt.closeAfter, Close: eng.Close,
			})
			if err != nil {
				t.Fatal(err)
			}
			tt.check(t, s, time.Since(began))
		})
	}
}

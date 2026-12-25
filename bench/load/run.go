package main

import (
	"context"
	"errors"
	"net/netip"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/randomizedcoder/icmpengine"
)

// Pinger is what the runner needs from the engine. *icmpengine.Engine has it.
type Pinger interface {
	Ping(ctx context.Context, addr netip.Addr, count int, interval time.Duration, opts ...icmpengine.PingOption) (icmpengine.Result, error)
	RejectedReplies() uint64
}

// lateCounter is an engine that counts replies read after their timeout.
// Engines before that counter do not have it; their runs report 0.
type lateCounter interface {
	LateReplies() uint64
}

// lateReplies reads p's late-reply counter, or 0 if it has none.
func lateReplies(p any) uint64 {
	if l, ok := p.(lateCounter); ok {
		return l.LateReplies()
	}
	return 0
}

// RunConfig is one run.
type RunConfig struct {
	Targets  []Target
	Count    int
	Interval time.Duration
	Timeouts []time.Duration // each Ping takes one, at random (see timeoutChoice)
	Payload  int
	Warmup   time.Duration
	Measure  time.Duration
	Floors   [mixBands]time.Duration // shortest possible RTT per band; 0 for none
	// CloseAfter, if above 0, calls Close this long into the measured time.
	CloseAfter time.Duration
	Close      func() error
	// BurstPct, if above 0, is the share of the targets that ping for the whole
	// run; the others ping only in the middle third of the measured time.
	BurstPct int
	// BurstPeriod, if above 0, makes that every other period of this length.
	BurstPeriod time.Duration
	// Grace is how long past the last timeout the runner waits for Pings
	// before cancelling them; 0 for 10 s.
	Grace time.Duration
}

// counters are the totals of one shard, split by live and dead targets.
// packets, ok and failed are in thousandths: a Ping's packets are taken as
// spread evenly over its duration, and only the share inside the measured
// time is counted (see windowShare). The other counts are whole events,
// counted for a Ping whose midpoint is in the measured time.
type counters struct {
	milliPackets, milliOK, milliFailed                    [2]atomic.Uint64
	pings, icmpErrors, outOfOrder, impossible, pingErrors [2]atomic.Uint64
	_                                                     [64]byte // no false sharing between shards
}

// windowShare is the share of [start, end] that lies in [w0, w1). A Ping of
// no duration counts whole if it is in the window.
func windowShare(start, end, w0, w1 time.Time) float64 {
	if !end.After(start) {
		if !start.Before(w0) && start.Before(w1) {
			return 1
		}
		return 0
	}
	lo, hi := start, end
	if lo.Before(w0) {
		lo = w0
	}
	if hi.After(w1) {
		hi = w1
	}
	if !hi.After(lo) {
		return 0
	}
	return float64(hi.Sub(lo)) / float64(end.Sub(start))
}

// spread returns, for each whole second from origin that [start, end]
// touches, the share of the interval in that second.
func spread(origin, start, end time.Time) map[int]float64 {
	out := map[int]float64{}
	if !end.After(start) {
		out[int(start.Sub(origin)/time.Second)] = 1
		return out
	}
	for sec := int(start.Sub(origin) / time.Second); ; sec++ {
		s0 := origin.Add(time.Duration(sec) * time.Second)
		if !s0.Before(end) {
			break
		}
		out[sec] = windowShare(start, end, s0, s0.Add(time.Second))
	}
	return out
}

// milli is n times share, in thousandths.
func milli(n int, share float64) uint64 { return uint64(float64(n)*share*1000 + 0.5) }

// shard is the part of the results that a set of workers adds to.
type shard struct {
	c     counters
	bands [mixBands]Hist
	below Hist // how far impossible RTTs are below their floor
}

// series counts packets per second of the run, in thousandths, each Ping's
// spread evenly over its duration.
type series struct {
	packets, ok []atomic.Uint64
}

func (s *series) add(origin, start, end time.Time, packets, ok int) {
	for sec, share := range spread(origin, start, end) {
		if sec >= 0 && sec < len(s.packets) {
			s.packets[sec].Add(milli(packets, share))
			s.ok[sec].Add(milli(ok, share))
		}
	}
}

// Run pings every target, each in its own goroutine, from a start spread
// over one interval until the end of the measured time. See counters for
// how a Ping that straddles the edge of the measured time is counted.
func Run(ctx context.Context, p Pinger, cfg RunConfig) (Summary, error) {
	if err := validateSchedule(len(cfg.Targets), cfg.Interval); err != nil {
		return Summary{}, err
	}
	if err := validateBurst(cfg.BurstPct, cfg.BurstPeriod); err != nil {
		return Summary{}, err
	}
	if len(cfg.Timeouts) == 0 {
		return Summary{}, errors.New("no timeout")
	}
	nShards := 4 * runtime.GOMAXPROCS(0)
	shards := make([]shard, nShards)
	total := cfg.Warmup + cfg.Measure
	ser := series{
		packets: make([]atomic.Uint64, int(total/time.Second)+1),
		ok:      make([]atomic.Uint64, int(total/time.Second)+1),
	}

	start := time.Now()
	warmEnd := start.Add(cfg.Warmup)
	measEnd := warmEnd.Add(cfg.Measure)
	// Pings still out at the end get their timeouts and more. One that has
	// not finished then is cancelled; it is past the measured time anyway.
	grace := cfg.Grace
	if grace == 0 {
		grace = 10 * time.Second
	}
	rctx, cancel := context.WithDeadline(ctx, measEnd.Add(time.Duration(cfg.Count)*max(slices.Max(cfg.Timeouts), cfg.Interval)+grace))
	defer cancel()

	var rejected, late [2]uint64
	var delays, wdelays [2][]uint64 // read- and write-delay counts at the start and end of the measured time
	var delayBounds, wdelayBounds []time.Duration
	var closeTook time.Duration
	var closeErr error
	// The clock goroutine runs to the end of the measured time even when
	// every worker has stopped (after Close), so the run always lasts as
	// long as asked and the collector sees its end.
	var bg sync.WaitGroup
	bg.Go(func() {
		if sleepUntil(ctx, warmEnd) {
			rejected[0], late[0] = p.RejectedReplies(), lateReplies(p)
			_, delays[0], _ = readDelays(p)
			_, wdelays[0], _ = writeDelays(p)
		}
		if cfg.CloseAfter > 0 && cfg.Close != nil && sleepUntil(ctx, warmEnd.Add(cfg.CloseAfter)) {
			t := time.Now()
			closeErr = cfg.Close()
			closeTook = time.Since(t)
		}
		if sleepUntil(ctx, measEnd) {
			rejected[1], late[1] = p.RejectedReplies(), lateReplies(p)
			delayBounds, delays[1], _ = readDelays(p)
			wdelayBounds, wdelays[1], _ = writeDelays(p)
		}
	})

	var sockets *SocketUse
	bg.Go(func() { sockets = watchSockets(ctx, p, warmEnd, measEnd) })

	// The options of a Ping, for each timeout.
	opts := make([][]icmpengine.PingOption, len(cfg.Timeouts))
	for i, d := range cfg.Timeouts {
		opts[i] = []icmpengine.PingOption{icmpengine.PingTimeout(d), icmpengine.PayloadSize(cfg.Payload)}
	}
	var wg sync.WaitGroup
	for i, t := range cfg.Targets {
		sh := &shards[i%nShards]
		kind := 0
		if t.Dead {
			kind = 1
		}
		floor := cfg.Floors[t.Band]
		hist := &sh.bands[t.Band]
		wg.Go(func() {
			choice := newTimeoutChoice(i, len(opts))
			// during pings from first to end, and reports whether to go on after that.
			during := func(first, end time.Time) bool {
				if !sleepUntil(rctx, first.Add(startOffset(i, len(cfg.Targets), cfg.Interval))) {
					return false
				}
				for time.Now().Before(end) {
					begin := time.Now()
					res, err := p.Ping(rctx, t.Addr, cfg.Count, cfg.Interval, opts[choice.next()]...)
					done := time.Now()
					// The runner cancels Pings still out long after the measured
					// time; that is not an error. A Ping that ends in an error
					// (cancelled, or the engine closed under it) still reports
					// the packets it sent: count them.
					stopped := err != nil && rctx.Err() != nil
					c := &sh.c
					ser.add(start, begin, done, res.Successes+res.Failures, res.Successes)
					if share := windowShare(begin, done, warmEnd, measEnd); share > 0 {
						c.milliPackets[kind].Add(milli(res.Successes+res.Failures, share))
						c.milliOK[kind].Add(milli(res.Successes, share))
						c.milliFailed[kind].Add(milli(res.Failures, share))
					}
					if mid := begin.Add(done.Sub(begin) / 2); !mid.Before(warmEnd) && mid.Before(measEnd) {
						if err == nil {
							c.pings[kind].Add(1) // whole Pings only
						}
						c.icmpErrors[kind].Add(uint64(len(res.ICMPErrors))) //nolint:gosec // non-negative
						c.outOfOrder[kind].Add(uint64(res.OutOfOrder))      //nolint:gosec // non-negative
						var imp uint64
						for _, rtt := range res.RTTs {
							hist.Add(rtt)
							if impossible(rtt, floor) {
								imp++
								sh.below.Add(floor - rtt)
							}
						}
						c.impossible[kind].Add(imp)
					}
					if stopped {
						return false
					}
					if err != nil {
						c.pingErrors[kind].Add(1)
						if errors.Is(err, icmpengine.ErrNotStarted) || errors.Is(err, context.Canceled) {
							return false
						}
						// A Ping that cannot start must not spin a CPU.
						if !sleepUntil(rctx, done.Add(10*time.Millisecond)) {
							return false
						}
					}
					next := nextPing(begin, cfg.Count, cfg.Interval)
					if !next.Before(end) {
						return true
					}
					if !sleepUntil(rctx, next) {
						return false
					}
				}
				return true
			}
			spans := activeSpans(i, len(cfg.Targets), cfg.BurstPct, cfg.BurstPeriod, cfg.Measure)
			if spans == nil {
				during(start, measEnd)
				return
			}
			for _, s := range spans {
				if !during(warmEnd.Add(s.from), warmEnd.Add(s.to)) {
					return
				}
			}
		})
	}
	wg.Wait()
	cancel()
	bg.Wait()

	sum := summarize(cfg, shards, &ser, start, warmEnd, measEnd)
	sum.Sockets = sockets
	sum.RejectedReplies = since(rejected)
	sum.LateReplies = since(late)
	sum.ReadDelay = delaySummary(delayBounds, delays[0], delays[1])
	sum.WriteDelay = delaySummary(wdelayBounds, wdelays[0], wdelays[1])
	if cfg.CloseAfter > 0 {
		sum.CloseSeconds = closeTook.Seconds()
		if closeErr != nil {
			sum.CloseError = closeErr.Error()
		}
	}
	return sum, nil
}

// sleepUntil waits until t, reporting false if ctx ended first.
func sleepUntil(ctx context.Context, t time.Time) bool {
	d := time.Until(t)
	if d <= 0 {
		return ctx.Err() == nil
	}
	tm := time.NewTimer(d)
	defer tm.Stop()
	select {
	case <-tm.C:
		return true
	case <-ctx.Done():
		return false
	}
}

// since returns how much a counter, read at the start and the end of the
// measured time, grew in it; 0 if the end was never read.
func since(c [2]uint64) uint64 {
	if c[1] < c[0] {
		return 0
	}
	return c[1] - c[0]
}

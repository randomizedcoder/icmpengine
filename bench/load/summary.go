package main

import (
	"math"
	"time"
)

// Quantiles of an RTT distribution, in microseconds.
type Quantiles struct {
	N    uint64  `json:"n"`
	P50  float64 `json:"p50_us"`
	P90  float64 `json:"p90_us"`
	P99  float64 `json:"p99_us"`
	P999 float64 `json:"p999_us"`
	Max  float64 `json:"max_us"`
}

func quantiles(h *Hist) Quantiles {
	us := func(q float64) float64 { return float64(h.Quantile(q)) / float64(time.Microsecond) }
	return Quantiles{N: h.N(), P50: us(0.5), P90: us(0.9), P99: us(0.99), P999: us(0.999), Max: us(1)}
}

// Counts are the totals over the measured time, for live or dead targets.
type Counts struct {
	Pings      uint64 `json:"pings"`
	Packets    uint64 `json:"packets"`
	OK         uint64 `json:"ok"`
	Failed     uint64 `json:"failed"`
	ICMPErrors uint64 `json:"icmp_errors"`
	OutOfOrder uint64 `json:"out_of_order"`
	Impossible uint64 `json:"impossible_rtts"`
	PingErrors uint64 `json:"ping_errors"`
}

// Summary is what one run writes, as JSON.
type Summary struct {
	StartUnix   float64 `json:"start_unix"`
	WarmEndUnix float64 `json:"warm_end_unix"`
	MeasEndUnix float64 `json:"measure_end_unix"`

	Targets    int     `json:"targets"`
	Count      int     `json:"count"`
	IntervalUS int64   `json:"interval_us"`
	TimeoutMS  int64   `json:"timeout_ms"`            // 0 if the Pings had several
	TimeoutsMS []int64 `json:"timeouts_ms,omitempty"` // then these
	Payload    int     `json:"payload"`
	Offered    float64 `json:"offered_per_s"` // 0 for a closed loop

	Live Counts `json:"live"`
	Dead Counts `json:"dead"`

	SentPerS        float64 `json:"sent_per_s"`
	OKPerS          float64 `json:"ok_per_s"`
	LiveSuccessPct  float64 `json:"live_success_pct"`
	RejectedReplies uint64  `json:"rejected_replies"`
	// LateReplies are replies read after their timeout: counted as
	// timeouts, however far behind the engine's expirer was. 0 for an
	// engine without the counter.
	LateReplies uint64 `json:"late_replies"`
	// ReadDelay is how long replies waited in the socket's queue before the
	// engine read them; nil for an engine without kernel timestamps.
	ReadDelay *DelaySummary `json:"read_delay,omitempty"`
	// WriteDelay is how long successful requests waited from registration
	// (where their timeout starts) to the return of their write; the RTT
	// counts from the write. nil for an engine that does not time writes.
	WriteDelay *DelaySummary `json:"write_delay,omitempty"`

	// Sockets is how many sockets per family the engine sent from; nil for one
	// that does not tell.
	Sockets *SocketUse `json:"sockets,omitempty"`

	RTT   Quantiles           `json:"rtt"`
	Bands [mixBands]Quantiles `json:"bands"`
	// BelowFloor is how far the impossible RTTs are below their floor. A
	// send time stamped late, by a thread that was preempted after the write,
	// makes them a little short; a reply given to the wrong request makes
	// them short by anything.
	BelowFloor *Quantiles `json:"below_floor,omitempty"`
	// PerSecond holds, for each second from the start, the packets sent in
	// it and how many of them got a reply (each Ping's spread evenly over
	// its duration).
	PerSecondSent []uint64 `json:"per_second_sent"`
	PerSecondOK   []uint64 `json:"per_second_ok"`

	CloseSeconds float64 `json:"close_s,omitempty"`
	CloseError   string  `json:"close_error,omitempty"`
}

func unix(t time.Time) float64 { return float64(t.UnixNano()) / 1e9 }

func summarize(cfg RunConfig, shards []shard, ser *series, start, warmEnd, measEnd time.Time) Summary {
	s := Summary{
		StartUnix: unix(start), WarmEndUnix: unix(warmEnd), MeasEndUnix: unix(measEnd),
		Targets: len(cfg.Targets), Count: cfg.Count, Payload: cfg.Payload,
		IntervalUS: cfg.Interval.Microseconds(),
		Offered:    offeredRate(len(cfg.Targets), cfg.Interval),
	}
	if len(cfg.Timeouts) == 1 {
		s.TimeoutMS = cfg.Timeouts[0].Milliseconds()
	} else {
		for _, d := range cfg.Timeouts {
			s.TimeoutsMS = append(s.TimeoutsMS, d.Milliseconds())
		}
	}
	var all, below Hist
	var bands [mixBands]Hist
	for i := range shards {
		below.Merge(&shards[i].below)
		c := &shards[i].c
		for k, dst := range []*Counts{&s.Live, &s.Dead} {
			dst.Pings += c.pings[k].Load()
			dst.Packets += (c.milliPackets[k].Load() + 500) / 1000
			dst.OK += (c.milliOK[k].Load() + 500) / 1000
			dst.Failed += (c.milliFailed[k].Load() + 500) / 1000
			dst.ICMPErrors += c.icmpErrors[k].Load()
			dst.OutOfOrder += c.outOfOrder[k].Load()
			dst.Impossible += c.impossible[k].Load()
			dst.PingErrors += c.pingErrors[k].Load()
		}
		for b := range bands {
			bands[b].Merge(&shards[i].bands[b])
			all.Merge(&shards[i].bands[b])
		}
	}
	for b := range bands {
		s.Bands[b] = quantiles(&bands[b])
	}
	s.RTT = quantiles(&all)
	if below.N() > 0 {
		q := quantiles(&below)
		s.BelowFloor = &q
	}
	secs := cfg.Measure.Seconds()
	if secs > 0 {
		s.SentPerS = float64(s.Live.Packets+s.Dead.Packets) / secs
		s.OKPerS = float64(s.Live.OK+s.Dead.OK) / secs
	}
	if s.Live.Packets > 0 {
		s.LiveSuccessPct = 100 * float64(s.Live.OK) / float64(s.Live.Packets)
	}
	for i := range ser.packets {
		s.PerSecondSent = append(s.PerSecondSent, (ser.packets[i].Load()+500)/1000)
		s.PerSecondOK = append(s.PerSecondOK, (ser.ok[i].Load()+500)/1000)
	}
	return s
}

// DelaySummary summarises one of the engine's delay histograms (read or
// write delays) over the measured time. Its buckets double from 1 µs, so a quantile is the upper bound of the
// bucket it falls in: up to twice the true value.
type DelaySummary struct {
	N     uint64  `json:"n"`
	P50US float64 `json:"p50_us"`
	P99US float64 `json:"p99_us"`
	// MaxUS is the upper bound of the highest non-empty bucket.
	MaxUS float64 `json:"max_us"`
	// Over counts the delays above the last bound; they count as that bound
	// in the quantiles.
	Over     uint64    `json:"over"`
	BoundsUS []float64 `json:"bounds_us"`
	Counts   []uint64  `json:"counts"` // len(BoundsUS)+1: the last is Over
}

// delaySummary is the delays counted between the snapshots before and after, or nil if the engine has no histogram (after is nil) or it is
// malformed.
func delaySummary(bounds []time.Duration, before, after []uint64) *DelaySummary {
	if after == nil || len(bounds) == 0 || len(after) != len(bounds)+1 || (before != nil && len(before) != len(after)) {
		return nil
	}
	rd := &DelaySummary{BoundsUS: make([]float64, len(bounds)), Counts: make([]uint64, len(after))}
	for i, b := range bounds {
		rd.BoundsUS[i] = float64(b) / float64(time.Microsecond)
	}
	for i, c := range after {
		if before != nil && before[i] <= c {
			c -= before[i]
		}
		rd.Counts[i] = c
		rd.N += c
	}
	rd.Over = rd.Counts[len(bounds)]
	// bound is bucket i's upper bound, the last bound for the overflow.
	bound := func(i int) float64 { return rd.BoundsUS[min(i, len(bounds)-1)] }
	q := func(f float64) float64 {
		if rd.N == 0 {
			return 0
		}
		rank := uint64(math.Ceil(f * float64(rd.N)))
		var seen uint64
		for i, c := range rd.Counts {
			if seen += c; seen >= max(rank, 1) {
				return bound(i)
			}
		}
		return bound(len(rd.Counts) - 1)
	}
	rd.P50US, rd.P99US = q(0.5), q(0.99)
	for i := len(rd.Counts) - 1; i >= 0; i-- {
		if rd.Counts[i] > 0 {
			rd.MaxUS = bound(i)
			break
		}
	}
	return rd
}

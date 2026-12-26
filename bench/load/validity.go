package main

import (
	"fmt"
	"math"
	"strings"
)

// RespCheck is what a run's validity needs from one responder, over the
// whole run.
type RespCheck struct {
	Host          string
	Sampled       bool
	InEchos       float64 // echo requests received (IPv4 and IPv6)
	OutEchoReps   float64 // echo replies sent
	SendErrors    float64 // ICMP messages its kernel failed to send
	NICDrops      float64 // rx_out_of_buffer + rx_discards_phy
	SoftirqMaxPct float64 // busiest CPU's softirq share in the measured time
	Queue         QueueCheck
	Clock         ClockCheck
}

// maxUnsent is the share of the echo requests that a responder may leave
// unanswered in a valid run, if its kernel counted a failed send for each. It
// is a tenth of the loss that a run of cycles may have, and they count as lost
// in the results.
const maxUnsent = 1e-5

// unanswered is how many echo requests got no reply.
func (r RespCheck) unanswered() float64 { return max(0, r.InEchos-r.OutEchoReps) }

// unansweredFault says why the unanswered requests make the run not valid, or
// nothing.
func (r RespCheck) unansweredFault() string {
	n := r.unanswered()
	if n == 0 || (n <= r.SendErrors && n <= r.InEchos*maxUnsent) {
		return ""
	}
	return fmt.Sprintf("responder %s answered %.0f fewer echo requests than it received (failed sends: %.0f)", r.Host, n, r.SendErrors)
}

// ClockCheck is how far a host's system clock was from its normal rate in the
// measured time.
type ClockCheck struct {
	Sampled bool
	PPM     float64 // the furthest, with its sign, in parts per million
}

// QueueCheck is what a responder's netem queues did over the whole run.
type QueueCheck struct {
	Sampled bool
	// Peak and Limit are of the queue that came closest to its limit, in
	// packets. A mix has a queue per band, and each fills by itself.
	Peak, Limit float64
	Drops       float64 // of all queues: tail drops and configured loss alike
}

// nearlyFull says whether the queue may have dropped at the tail, or would
// have with a few more packets.
func (q QueueCheck) nearlyFull() bool { return q.Peak*100 >= q.Limit*maxQueuePct }

// Check is what a run's validity needs.
type Check struct {
	EngineSampled bool
	Pings         uint64 // whole Ping calls that ended in the measured time
	Responders    []RespCheck
	Netem         bool // the row delays or drops replies, and its queues were to be sampled
	Loss          bool // some of the netem drops are asked for
	Clocks        bool // the hosts' clock rates were to be sampled
	EngineClock   ClockCheck
}

// maxClockPPM is the clock rate error above which a run's times are not to be
// trusted. ntpd and chrony stay below it; at 500 ppm a delay of 200 ms is
// 0.1 ms off.
const maxClockPPM = 500

// maxSoftirqPct is the softirq share of one responder CPU above which the
// responder, not the engine, may be the limit.
const maxSoftirqPct = 80

// validate says whether the test bed, rather than the engine, was the
// limit, and why. Drops on the engine's own host (socket queue, NIC) are
// results, not faults of the test bed.
func validate(c Check) (bool, string) {
	var why []string
	if !c.EngineSampled {
		why = append(why, "not sampled: engine host")
	}
	if c.Pings == 0 {
		// RTTs and events are counted per finished Ping: with none, the
		// row's Pings are too long for the run.
		why = append(why, "no Ping finished in the measured time")
	}
	why = append(why, clockFaults(c, c.EngineClock, "engine host")...) // it times the RTTs
	for _, r := range c.Responders {
		if !r.Sampled {
			why = append(why, "not sampled: "+r.Host)
			continue
		}
		if f := r.unansweredFault(); f != "" {
			why = append(why, f)
		}
		if r.NICDrops > 0 {
			why = append(why, fmt.Sprintf("responder NIC %s dropped %.0f packets", r.Host, r.NICDrops))
		}
		if r.SoftirqMaxPct > maxSoftirqPct {
			why = append(why, fmt.Sprintf("responder CPU %s: softirq %.0f %% on one CPU", r.Host, r.SoftirqMaxPct))
		}
		why = append(why, queueFaults(c, r)...)
		if c.Netem { // netem times the delays by the responder's clock
			why = append(why, clockFaults(c, r.Clock, r.Host)...)
		}
	}
	return len(why) == 0, strings.Join(why, "; ")
}

// clockFaults says whether a host's clock ran too fast or too slow.
func clockFaults(c Check, clock ClockCheck, host string) []string {
	switch {
	case !c.Clocks:
		return nil
	case !clock.Sampled:
		return []string{"clock not measured: " + host}
	case math.Abs(clock.PPM) > maxClockPPM:
		return []string{fmt.Sprintf("clock of %s ran %+.0f ppm off", host, clock.PPM)}
	}
	return nil
}

// queueFaults says whether a responder's netem queue dropped replies that the
// row did not ask it to. netem has one counter for its random loss and its
// tail drops, so with loss only the length of the queue can tell.
func queueFaults(c Check, r RespCheck) []string {
	if !c.Netem {
		return nil
	}
	if !r.Queue.Sampled {
		return []string{"netem queue not measured: " + r.Host}
	}
	var why []string
	if r.Queue.nearlyFull() {
		why = append(why, fmt.Sprintf("netem queue nearly full on %s: %.0f of %.0f", r.Host, r.Queue.Peak, r.Queue.Limit))
	}
	if !c.Loss && r.Queue.Drops > 0 {
		why = append(why, fmt.Sprintf("netem tail drop on %s: %.0f replies", r.Host, r.Queue.Drops))
	}
	return why
}

package main

import (
	"fmt"
	"strings"
)

// RespCheck is what a run's validity needs from one responder, over the
// whole run.
type RespCheck struct {
	Host          string
	Sampled       bool
	InEchos       float64 // echo requests received (IPv4 and IPv6)
	OutEchoReps   float64 // echo replies sent
	NICDrops      float64 // rx_out_of_buffer + rx_discards_phy
	SoftirqMaxPct float64 // busiest CPU's softirq share in the measured time
}

// Check is what a run's validity needs.
type Check struct {
	EngineSampled bool
	Pings         uint64 // whole Ping calls that ended in the measured time
	Responders    []RespCheck
}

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
	for _, r := range c.Responders {
		switch {
		case !r.Sampled:
			why = append(why, "not sampled: "+r.Host)
			continue
		case r.InEchos > r.OutEchoReps:
			why = append(why, fmt.Sprintf("responder %s answered %.0f fewer echo requests than it received", r.Host, r.InEchos-r.OutEchoReps))
		}
		if r.NICDrops > 0 {
			why = append(why, fmt.Sprintf("responder NIC %s dropped %.0f packets", r.Host, r.NICDrops))
		}
		if r.SoftirqMaxPct > maxSoftirqPct {
			why = append(why, fmt.Sprintf("responder CPU %s: softirq %.0f %% on one CPU", r.Host, r.SoftirqMaxPct))
		}
	}
	return len(why) == 0, strings.Join(why, "; ")
}

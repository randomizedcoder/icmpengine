package main

import (
	"strings"
	"testing"
)

func TestValidity(t *testing.T) {
	good := RespCheck{Host: "hp2", Sampled: true, InEchos: 1000, OutEchoReps: 1000, SoftirqMaxPct: 30}
	resp := func(f func(*RespCheck)) RespCheck { r := good; f(&r); return r }
	tests := []struct {
		description   string
		check         Check
		expectedValid bool
		expectedWhy   string // part of the reason
	}{
		{description: "positive: all counters agree", check: Check{EngineSampled: true, Pings: 100, Responders: []RespCheck{good}}, expectedValid: true},
		{description: "positive: two responders, both fine", check: Check{EngineSampled: true, Pings: 100, Responders: []RespCheck{good, resp(func(r *RespCheck) { r.Host = "hp3" })}}, expectedValid: true},
		{description: "negative: responder received more echo requests than it answered",
			check: Check{EngineSampled: true, Pings: 100, Responders: []RespCheck{resp(func(r *RespCheck) { r.OutEchoReps = 990 })}}, expectedWhy: "responder hp2 answered 10 fewer"},
		{description: "positive: failed sends explain a few unanswered requests",
			check: Check{EngineSampled: true, Pings: 100, Responders: []RespCheck{resp(func(r *RespCheck) { r.InEchos, r.OutEchoReps, r.SendErrors = 83280000, 83279998, 2 })}}, expectedValid: true},
		{description: "negative: failed sends explain only some of them",
			check: Check{EngineSampled: true, Pings: 100, Responders: []RespCheck{resp(func(r *RespCheck) { r.InEchos, r.OutEchoReps, r.SendErrors = 83280000, 83279998, 1 })}}, expectedWhy: "responder hp2 answered 2 fewer"},
		{description: "negative: many unanswered, all failed sends",
			check: Check{EngineSampled: true, Pings: 100, Responders: []RespCheck{resp(func(r *RespCheck) { r.InEchos, r.OutEchoReps, r.SendErrors = 1e6, 999000, 1000 })}}, expectedWhy: "responder hp2 answered 1000 fewer"},
		{description: "boundary: exactly 0.001 % unanswered",
			check: Check{EngineSampled: true, Pings: 100, Responders: []RespCheck{resp(func(r *RespCheck) { r.InEchos, r.OutEchoReps, r.SendErrors = 1e6, 999990, 10 })}}, expectedValid: true},
		{description: "boundary: one more than 0.001 %",
			check: Check{EngineSampled: true, Pings: 100, Responders: []RespCheck{resp(func(r *RespCheck) { r.InEchos, r.OutEchoReps, r.SendErrors = 1e6, 999989, 11 })}}, expectedWhy: "responder hp2 answered 11 fewer"},
		{description: "corner: failed sends, but every request was answered",
			check: Check{EngineSampled: true, Pings: 100, Responders: []RespCheck{resp(func(r *RespCheck) { r.InEchos, r.OutEchoReps, r.SendErrors = 1000, 1000, 5 })}}, expectedValid: true},
		{description: "corner: more failed sends than unanswered requests",
			check: Check{EngineSampled: true, Pings: 100, Responders: []RespCheck{resp(func(r *RespCheck) { r.InEchos, r.OutEchoReps, r.SendErrors = 1e6, 999995, 9 })}}, expectedValid: true},
		{description: "corner: one of two responders has unexplained ones",
			check: Check{EngineSampled: true, Pings: 100, Responders: []RespCheck{
				resp(func(r *RespCheck) { r.InEchos, r.OutEchoReps, r.SendErrors = 1e6, 999995, 5 }),
				resp(func(r *RespCheck) { r.Host, r.InEchos, r.OutEchoReps = "hp3", 1e6, 999995 }),
			}}, expectedWhy: "responder hp3 answered 5 fewer"},
		{description: "negative: responder NIC ran out of receive buffers",
			check: Check{EngineSampled: true, Pings: 100, Responders: []RespCheck{resp(func(r *RespCheck) { r.NICDrops = 3 })}}, expectedWhy: "responder NIC hp2"},
		{description: "negative: responder softirq above 80 % on one CPU",
			check: Check{EngineSampled: true, Pings: 100, Responders: []RespCheck{resp(func(r *RespCheck) { r.SoftirqMaxPct = 85 })}}, expectedWhy: "responder CPU hp2"},
		{description: "negative: engine host not sampled", check: Check{Pings: 100, Responders: []RespCheck{good}}, expectedWhy: "not sampled: engine host"},
		{description: "negative: responder not sampled", check: Check{EngineSampled: true, Pings: 100, Responders: []RespCheck{{Host: "hp3"}}}, expectedWhy: "not sampled: hp3"},
		{description: "boundary: softirq exactly 80 % is still valid",
			check: Check{EngineSampled: true, Pings: 100, Responders: []RespCheck{resp(func(r *RespCheck) { r.SoftirqMaxPct = 80 })}}, expectedValid: true},
		{description: "negative: no Ping finished in the measured time",
			check: Check{EngineSampled: true, Responders: []RespCheck{good}}, expectedWhy: "no Ping finished"},
		{description: "boundary: one Ping finished is enough",
			check: Check{EngineSampled: true, Pings: 1, Responders: []RespCheck{good}}, expectedValid: true},
		{description: "corner: more replies than requests (netem duplicate) is valid",
			check: Check{EngineSampled: true, Pings: 100, Responders: []RespCheck{resp(func(r *RespCheck) { r.OutEchoReps = 1010 })}}, expectedValid: true},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			valid, why := validate(tt.check)
			if valid != tt.expectedValid {
				t.Fatalf("valid = %t (%s), expected %t", valid, why, tt.expectedValid)
			}
			if tt.expectedWhy != "" && !strings.Contains(why, tt.expectedWhy) {
				t.Errorf("reason %q, expected it to contain %q", why, tt.expectedWhy)
			}
		})
	}
}

func TestNetemValidity(t *testing.T) {
	// queue is a responder whose fullest queue reached peak of 100,000.
	queue := func(peak, drops float64) QueueCheck {
		return QueueCheck{Sampled: true, Peak: peak, Limit: 100000, Drops: drops}
	}
	tests := []struct {
		description string
		netem, loss bool
		queue       QueueCheck
		expectedWhy string // "" for valid
	}{
		{description: "positive: no loss asked for, none seen, 20,000 queued", netem: true, queue: queue(20000, 0)},
		{description: "boundary: 1 below 90 % of the limit", netem: true, queue: queue(89999, 0)},
		{description: "boundary: 90 % of the limit", netem: true, queue: queue(90000, 0), expectedWhy: "nearly full on hp2: 90000 of 100000"},
		{description: "negative: no loss asked for, 1 drop", netem: true, queue: queue(20000, 1), expectedWhy: "tail drop on hp2: 1 "},
		{description: "corner: drops of a row with loss are its own", netem: true, loss: true, queue: queue(20000, 6000)},
		{description: "corner: with loss, the length of the queue still counts", netem: true, loss: true, queue: queue(95000, 6000), expectedWhy: "nearly full"},
		{description: "corner: netem but no samples of it", netem: true, expectedWhy: "not measured: hp2"},
		{description: "corner: no netem, no samples needed"},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			valid, why := validate(Check{EngineSampled: true, Pings: 1, Netem: tt.netem, Loss: tt.loss,
				Responders: []RespCheck{{Host: "hp2", Sampled: true, Queue: tt.queue}}})
			if valid != (tt.expectedWhy == "") || !strings.Contains(why, tt.expectedWhy) {
				t.Errorf("valid %t (%q), expected reason %q", valid, why, tt.expectedWhy)
			}
		})
	}
}

func TestClockValidity(t *testing.T) {
	at := func(ppm float64) ClockCheck { return ClockCheck{Sampled: true, PPM: ppm} }
	tests := []struct {
		description       string
		unsampled         bool // a run from before the clocks were sampled
		noNetem           bool
		engine, responder ClockCheck
		expectedWhy       string // "" for valid
	}{
		{description: "positive: both within a few ppm", engine: at(0.1), responder: at(-6)},
		{description: "boundary: exactly 500 ppm", engine: at(500), responder: at(-500)},
		{description: "boundary: just over, slow", engine: at(0), responder: at(-501), expectedWhy: "clock of hp2 ran -501 ppm off"},
		{description: "negative: the responder's clock 7 % fast", engine: at(0), responder: at(72000), expectedWhy: "clock of hp2 ran +72000 ppm off"},
		{description: "negative: the engine's clock off", engine: at(900), responder: at(0), expectedWhy: "clock of engine host ran +900 ppm off"},
		{description: "negative: the engine's clock off without netem", noNetem: true, engine: at(900), expectedWhy: "clock of engine host"},
		{description: "negative: responder not sampled", engine: at(0), expectedWhy: "clock not measured: hp2"},
		{description: "negative: engine not sampled", responder: at(0), expectedWhy: "clock not measured: engine host"},
		{description: "corner: without netem the responder's clock times nothing", noNetem: true, engine: at(0), responder: at(72000)},
		{description: "corner: results from before the clocks were sampled", unsampled: true},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			valid, why := validate(Check{EngineSampled: true, Pings: 1, Netem: !tt.noNetem, Clocks: !tt.unsampled, EngineClock: tt.engine,
				Responders: []RespCheck{{Host: "hp2", Sampled: true, Queue: QueueCheck{Sampled: true, Limit: 100}, Clock: tt.responder}}})
			if valid != (tt.expectedWhy == "") || !strings.Contains(why, tt.expectedWhy) {
				t.Errorf("valid %t (%q), expected reason %q", valid, why, tt.expectedWhy)
			}
		})
	}
}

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

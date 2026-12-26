package main

import (
	"fmt"
	"os/exec"
	"slices"
	"strings"
	"testing"
)

// lib runs a snippet of bash after lib.sh and returns its output.
func lib(t *testing.T, snippet string) string {
	t.Helper()
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("no bash")
	}
	out, err := exec.Command(bash, "-c", "source ./lib.sh; "+snippet).CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	return strings.TrimSpace(string(out))
}

func TestNetemCommand(t *testing.T) {
	const tc = "tc qdisc replace dev eth0 root handle 1: prio bands 2 priomap 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n" +
		"tc qdisc add dev eth0 parent 1:2 handle 20: netem limit 100000 "
	tests := []struct {
		description string
		row         Row
		expected    string
	}{
		{description: "positive: delay and jitter, normally distributed", row: Row{DelayMS: 200, JitterMS: 40}, expected: tc + "delay 200ms 40ms distribution normal"},
		{description: "positive: loss alone", row: Row{LossPct: 2.5}, expected: tc + "loss 2.5%"},
		{description: "positive: delay, jitter, loss and more", row: Row{DelayMS: 20, JitterMS: 3, LossPct: 1, Netem: "duplicate 1%"},
			expected: tc + "delay 20ms 3ms distribution normal loss 1% duplicate 1%"},
		{description: "boundary: no jitter, no distribution", row: Row{DelayMS: 200}, expected: tc + "delay 200ms"},
		{description: "boundary: nothing to do, no netem at all", row: Row{}, expected: ""},
		{description: "corner: reorder (F4)", row: Row{DelayMS: 1, Netem: "reorder 25% 50%"}, expected: tc + "delay 1ms reorder 25% 50%"},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			got := lib(t, fmt.Sprintf("netem_tc eth0 %d %d %g %q", tt.row.DelayMS, tt.row.JitterMS, tt.row.LossPct, tt.row.Netem))
			if got != tt.expected {
				t.Errorf("got  %q\nwant %q", got, tt.expected)
			}
			// The matrix and the script must agree on which rows have a queue.
			if (got != "") != tt.row.hasNetem() {
				t.Errorf("command %q, but hasNetem = %t", got, tt.row.hasNetem())
			}
		})
	}
}

// The rows are checked against netemLimit; the queues get NETEM_LIMIT.
func TestNetemLimitAgrees(t *testing.T) {
	if got := lib(t, "unset NETEM_LIMIT; source ./lib.sh; echo $NETEM_LIMIT"); got != fmt.Sprint(netemLimit) {
		t.Errorf("lib.sh has a limit of %s, matrix.go %d", got, netemLimit)
	}
}

// Only echo replies may be delayed: everything else, PTP above all, has to
// stay in band 1:1, which has no netem.
func TestReplyRules(t *testing.T) {
	fakeMix := "BIN=$(mktemp -d); trap 'rm -r $BIN' EXIT; printf '#!/bin/sh\nprintf \"0 20 3 0\\\\n1 50 0 2\\\\n\"\n' > $BIN/ieload; chmod +x $BIN/ieload; "
	tests := []struct {
		description string
		snippet     string
		expected    []string // the rules, in order
	}{
		{description: "positive: one netem, all echo replies to its band", snippet: "netem_nft eth0", expected: []string{
			`oifname "eth0" icmp type echo-reply meta priority set 1:2`,
			`oifname "eth0" icmpv6 type echo-reply meta priority set 1:2`,
		}},
		{description: "positive: a mix, by the source address", snippet: fakeMix + "mix_nft any eth0", expected: []string{
			`oifname "eth0" icmp type echo-reply meta priority set ip saddr & 0.0.0.7 map { 0.0.0.0 : 1:2, 0.0.0.1 : 1:3 }`,
			`oifname "eth0" icmpv6 type echo-reply meta priority set ip6 saddr & ::7 map { ::0 : 1:2, ::1 : 1:3 }`,
		}},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			var got []string
			for line := range strings.Lines(lib(t, tt.snippet)) {
				if strings.Contains(line, "priority set") {
					got = append(got, strings.TrimSpace(line))
				}
			}
			if !slices.Equal(got, tt.expected) {
				t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(tt.expected, "\n"))
			}
		})
	}
}

package main

import (
	"fmt"
	"os/exec"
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
	const tc = "tc qdisc replace dev eth0 root netem limit 100000 "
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

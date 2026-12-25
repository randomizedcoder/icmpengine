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
	const (
		prio = "tc qdisc replace dev eth0 root handle 1: prio bands %d priomap 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n"
		band = "tc qdisc add dev eth0 parent 1:%d handle %d0: netem limit 100000 "
	)
	one := fmt.Sprintf(prio, 2) + fmt.Sprintf(band, 2, 2)
	tests := []struct {
		description string
		snippet     string
		expected    string
	}{
		{description: "positive: delay and jitter, normally distributed", snippet: "netem_tc eth0 50 5 0", expected: one + "delay 50ms 5ms distribution normal"},
		{description: "positive: loss alone", snippet: "netem_tc eth0 0 0 2.5", expected: one + "loss 2.5%"},
		{description: "positive: a mix, one netem per band", snippet: fakeMix + "mix_tc any eth0",
			expected: fmt.Sprintf(prio, 9) + fmt.Sprintf(band, 2, 2) + "delay 20ms 3ms distribution normal\n" +
				fmt.Sprintf(band, 3, 3) + "delay 50ms loss 2%"},
		{description: "negative: nothing to do, no netem at all", snippet: "netem_tc eth0 0 0 0", expected: ""},
		{description: "boundary: 1 ms, no jitter, no distribution", snippet: "netem_tc eth0 1 0 0", expected: one + "delay 1ms"},
		{description: "corner: delay, jitter and loss together", snippet: "netem_tc eth0 20 3 1", expected: one + "delay 20ms 3ms distribution normal loss 1%"},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			if got := lib(t, tt.snippet); got != tt.expected {
				t.Errorf("got  %q\nwant %q", got, tt.expected)
			}
		})
	}
}

// fakeMix makes "bbcmp matrix -mix" print two bands.
const fakeMix = "BIN=$(mktemp -d); trap 'rm -r $BIN' EXIT; printf '#!/bin/sh\nprintf \"0 20 3 0\\\\n1 50 0 2\\\\n\"\n' > $BIN/bbcmp; chmod +x $BIN/bbcmp; "

// Only echo replies may be delayed. Everything else, PTP and ARP above all, has
// to match no rule, and so stay in band 1:1, which has no netem.
func TestReplyRules(t *testing.T) {
	tests := []struct {
		description string
		snippet     string
		expected    []string // every rule of the chain, in order
	}{
		{description: "positive: one netem, IPv4 and IPv6 echo replies to its band and no other packet", snippet: "netem_nft eth0", expected: []string{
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
				line = strings.TrimSpace(line)
				switch {
				case line == "}", strings.HasPrefix(line, "table"), strings.HasPrefix(line, "delete"),
					strings.HasPrefix(line, "chain"), strings.HasPrefix(line, "type filter"):
				default:
					got = append(got, line)
				}
			}
			if !slices.Equal(got, tt.expected) {
				t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(tt.expected, "\n"))
			}
		})
	}
}

// No script may put a netem at the root of an interface: that delays PTP.
func TestNoRootNetem(t *testing.T) {
	out, err := exec.Command("grep", "-nE", "root( handle [0-9]+:)? netem", "run.sh", "lib.sh", "setup.sh", "pass.sh").CombinedOutput()
	if err == nil {
		t.Errorf("netem at the root:\n%s", out)
	}
}

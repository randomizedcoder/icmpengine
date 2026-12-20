package main

import (
	"bufio"
	"io"
	"strconv"
	"strings"
)

// parseProm reads Prometheus text format and returns the samples whose full
// name (with labels, as written) is in want. Lines that do not parse are
// skipped: a probe response is small and a bad line must not fail the run.
func parseProm(r io.Reader, want map[string]bool) map[string]float64 {
	out := make(map[string]float64, len(want))
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := sc.Text()
		if line == "" || line[0] == '#' {
			continue
		}
		i := strings.LastIndexByte(line, ' ')
		if i <= 0 {
			continue
		}
		name := line[:i]
		if !want[name] {
			continue
		}
		v, err := strconv.ParseFloat(line[i+1:], 64)
		if err != nil {
			continue
		}
		out[name] = v
	}
	return out
}

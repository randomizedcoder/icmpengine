package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// The calibration of docs/experiments/slow-sends-calibration.md: when an engine would have
// grown that does so after some looks in a row, 10 ms apart, with a send that waited longer
// than a limit.

// slowLimitsMS are the limits, and the names of their counts in the log are ms5 and so on.
var slowLimitsMS = []int{5, 10, 20, 40}

// slowPairs are the limits (in ms) and numbers of looks to choose from.
var slowPairs = [][2]int{{10, 2}, {10, 3}, {20, 2}, {20, 3}, {40, 2}, {40, 3}}

// slowGrace is how long after a burst its sends may still be slow, in seconds.
const slowGrace = 1.0

// slowLook is a look that found slow sends.
type slowLook struct {
	t       float64 // from the start of the measured time, in seconds
	number  int     // of the look
	sockets int
	counts  map[int]int // by limit, in ms
}

// parseSlowLooks reads the lines of the calibration's engine from its log, and skips others.
func parseSlowLooks(r io.Reader, start float64) ([]slowLook, error) {
	var out []slowLook
	lines := bufio.NewScanner(r)
	for lines.Scan() {
		line := lines.Text()
		if !strings.Contains(line, `msg="slow sends, `) {
			continue
		}
		field := map[string]string{}
		for _, f := range strings.Fields(line) {
			if k, v, ok := strings.Cut(f, "="); ok {
				field[k] = v
			}
		}
		at, err := time.Parse(time.RFC3339Nano, field["time"])
		if err != nil {
			return nil, fmt.Errorf("log line %q: %w", line, err)
		}
		l := slowLook{t: float64(at.UnixNano())/1e9 - start, counts: map[int]int{}}
		number := func(name string) int {
			n, e := strconv.Atoi(field[name])
			if e != nil && err == nil {
				err = fmt.Errorf("log line %q: %s: %w", line, name, e)
			}
			return n
		}
		l.number, l.sockets = number("look"), number("sockets")
		for _, ms := range slowLimitsMS {
			l.counts[ms] = number("ms" + strconv.Itoa(ms))
		}
		if err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, lines.Err()
}

// alarms are the times at which so many looks in a row had a send slower than limitMS, with
// fewer than most sockets. Looks that go on like that are one alarm.
func alarms(looks []slowLook, limitMS, inARow, most int) []float64 {
	var out []float64
	row, last := 0, -2
	for _, l := range looks {
		if l.counts[limitMS] == 0 || l.sockets >= most {
			continue // so the next one is not in a row with those before
		}
		if l.number != last+1 {
			row = 0
		}
		last = l.number
		if row++; row == inARow {
			out = append(out, l.t)
		}
	}
	return out
}

// slowResult is what one pair does in one run.
type slowResult struct {
	seen  float64 // the longest from the start of a burst to the alarm; +Inf for never
	wrong int     // alarms without a burst
}

func judgeSlow(at []float64, bursts []span, measure float64) slowResult {
	r := slowResult{}
	for _, b := range bursts {
		seen := math.Inf(1)
		for _, t := range at {
			if t >= b.from.Seconds() && t < b.to.Seconds() {
				seen = t - b.from.Seconds()
				break
			}
		}
		r.seen = max(r.seen, seen)
	}
	for _, t := range at {
		in := t < 0 || t >= measure
		for _, b := range bursts {
			in = in || t >= b.from.Seconds() && t < b.to.Seconds()+slowGrace
		}
		if !in {
			r.wrong++
		}
	}
	return r
}

// burstsOf are the bursts of a run, from its settings.
func burstsOf(params map[string]string) ([]span, time.Duration, error) {
	num := func(k string) (time.Duration, error) {
		n, err := strconv.Atoi(params[k])
		if err != nil || n <= 0 {
			return 0, fmt.Errorf("%s=%q in params.env, want a number above 0", k, params[k])
		}
		return time.Duration(n) * time.Second, nil
	}
	measure, err := num("MEASURE_S")
	if err != nil {
		return nil, 0, err
	}
	b := Burst{Pct: 10}
	switch params["SPECIAL"] {
	case "burst":
	case "cycles":
		if b.On, err = num("BURST_ON_S"); err != nil {
			return nil, 0, err
		}
		if b.Off, err = num("BURST_OFF_S"); err != nil {
			return nil, 0, err
		}
	case "burst-fast":
		return nil, 0, errors.New("not for row S2")
	default:
		return nil, measure, nil
	}
	return b.activeSpans(99, 100, measure), measure, nil
}

// cmdSlowSends writes a CSV line for each pair and run in args.
func cmdSlowSends(args []string, w io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: ieload slow-sends DIR...")
	}
	fmt.Fprintln(w, "run,limit_ms,looks,bursts,seen_s,false_alarms,valid")
	for _, dir := range args {
		r, err := loadRun(dir)
		if err != nil {
			return err
		}
		bursts, measure, err := burstsOf(r.Params)
		if err != nil {
			return fmt.Errorf("%s: %w", dir, err)
		}
		most, err := strconv.Atoi(r.Params["AUTO_SOCKETS"])
		if err != nil {
			return fmt.Errorf("%s: AUTO_SOCKETS: %w", dir, err)
		}
		f, err := os.Open(filepath.Join(dir, "governor.log")) //nolint:gosec // the operator's results directory
		if err != nil {
			return err
		}
		looks, err := parseSlowLooks(f, r.Summary.WarmEndUnix)
		_ = f.Close() // only read
		if err != nil {
			return fmt.Errorf("%s: %w", dir, err)
		}
		for _, p := range slowPairs {
			got := judgeSlow(alarms(looks, p[0], p[1], most), bursts, measure.Seconds())
			seen := ""
			switch {
			case math.IsInf(got.seen, 1):
				seen = "never"
			case len(bursts) > 0:
				seen = fmt.Sprintf("%.3f", got.seen)
			}
			fmt.Fprintf(w, "%s,%d,%d,%d,%s,%d,%t\n", dir, p[0], p[1], len(bursts), seen, got.wrong, r.Valid)
		}
	}
	return nil
}

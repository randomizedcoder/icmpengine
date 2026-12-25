package main

import (
	"bufio"
	"context"
	"encoding/csv"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

// The collector looks at the receive queues once a second. They can go from empty to
// full in a fraction of that, so "bbcmp rxq" looks at them alone, every few
// milliseconds, and "bbcmp rises" says how fast they filled.

// rxqSample is one look at the ping sockets of both families.
type rxqSample struct {
	T     float64 // Unix time
	Bytes float64 // in the fullest receive queue
	Drops float64 // of all sockets, since they were opened
}

// readRxq looks once. root is "/proc" unless under test.
func readRxq(root string) (rxqSample, error) {
	out := rxqSample{T: float64(time.Now().UnixNano()) / 1e9}
	for _, name := range []string{"icmp", "icmp6"} {
		f, err := os.Open(filepath.Join(root, "net", name)) // #nosec G304 -- /proc
		if err != nil {
			return out, err
		}
		s := Sample{}
		err = errors.Join(parseICMPSockets(f, name, s), f.Close())
		if err != nil {
			return out, err
		}
		out.Bytes = max(out.Bytes, s[name+".rxq_max_bytes"])
		out.Drops += s[name+".sock_drops"]
	}
	return out, nil
}

// watchRxq writes a line for each look until ctx is canceled.
func watchRxq(ctx context.Context, root string, every time.Duration, w io.Writer) error {
	if every <= 0 {
		return fmt.Errorf("rxq: -every %v must be above 0", every)
	}
	bw := bufio.NewWriter(w)
	fmt.Fprintln(bw, "t,bytes,drops")
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		s, err := readRxq(root)
		if err != nil {
			return errors.Join(err, bw.Flush())
		}
		fmt.Fprintf(bw, "%.6f,%.0f,%.0f\n", s.T, s.Bytes, s.Drops)
		select {
		case <-ctx.Done():
			return bw.Flush()
		case <-tick.C:
		}
	}
}

func cmdRxq(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("rxq", flag.ExitOnError)
	every := fs.Duration("every", 5*time.Millisecond, "time between looks")
	out := fs.String("out", "", "CSV file; empty for standard output")
	_ = fs.Parse(args)
	if *out == "" {
		return watchRxq(ctx, "/proc", *every, os.Stdout)
	}
	f, err := os.Create(*out)
	if err != nil {
		return err
	}
	return errors.Join(watchRxq(ctx, "/proc", *every, f), f.Close())
}

// rise is one time that a queue was above the first level.
type rise struct {
	T     float64 // when it was first seen above it
	Full  float64 // seconds from the last look below the level to the first drop; -1 if nothing was dropped
	Peak  float64 // the fullest, as a share of the buffer
	Drops float64
}

// findRises returns the times a queue was above level, a share of size. The start of
// each is taken as the last look below it, and its end as the first drop seen, so
// Full is at most one look too long at either end. Drops without a look above
// the level are a rise too, of the time between two looks.
func findRises(samples []rxqSample, size, level float64) []rise {
	var out []rise
	var cur *rise
	for i, s := range samples {
		if i == 0 {
			continue
		}
		last := samples[i-1]
		drops := max(s.Drops-last.Drops, 0) // it falls when sockets are closed
		if cur == nil && (s.Bytes > level*size || drops > 0) {
			out = append(out, rise{T: s.T, Full: -1})
			cur = &out[len(out)-1]
			// As the start: the last look before.
			cur.T = last.T
		}
		if cur == nil {
			continue
		}
		cur.Peak = max(cur.Peak, s.Bytes/size)
		if drops > 0 && cur.Full < 0 {
			cur.Full = s.T - cur.T
		}
		cur.Drops += drops
		if s.Bytes <= level*size {
			cur = nil
		}
	}
	return out
}

func readRxqCSV(r io.Reader) ([]rxqSample, error) {
	cr := csv.NewReader(r)
	cr.FieldsPerRecord = 3
	rows, err := cr.ReadAll()
	if err != nil {
		return nil, fmt.Errorf("rxq: %w", err)
	}
	if len(rows) == 0 {
		return nil, errors.New("rxq: empty file")
	}
	out := make([]rxqSample, 0, len(rows)-1)
	for i, row := range rows[1:] {
		var v [3]float64
		for k := range v {
			if v[k], err = strconv.ParseFloat(row[k], 64); err != nil {
				return nil, fmt.Errorf("rxq: line %d: %w", i+2, err)
			}
		}
		out = append(out, rxqSample{T: v[0], Bytes: v[1], Drops: v[2]})
	}
	return out, nil
}

func cmdRises(args []string) error {
	fs := flag.NewFlagSet("rises", flag.ExitOnError)
	size := fs.Float64("size", 26214400, "receive buffer in bytes")
	level := fs.Float64("level", 0.25, "a rise begins above this share of it")
	from := fs.Float64("from", 0, "leave out what was before this Unix time, such as warm_end_unix of the summary")
	_ = fs.Parse(args)
	if *size <= 0 || *level < 0 || *level >= 1 {
		return errors.New("rises: -size must be above 0, and -level at least 0 and below 1")
	}
	fmt.Println("file,at_s,to_full_ms,peak_pct,drops")
	for _, name := range fs.Args() {
		f, err := os.Open(name) // #nosec G304 -- named by the operator
		if err != nil {
			return err
		}
		samples, err := readRxqCSV(f)
		if err = errors.Join(err, f.Close()); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		gap := 0.0
		for i := 1; i < len(samples); i++ {
			gap = max(gap, samples[i].T-samples[i-1].T)
		}
		for _, r := range findRises(samples, *size, *level) {
			if r.T < *from {
				continue
			}
			full := ""
			if r.Full >= 0 {
				full = strconv.FormatFloat(r.Full*1000, 'f', 1, 64)
			}
			fmt.Printf("%s,%.3f,%s,%.1f,%.0f\n", name, r.T-max(*from, samples[0].T), full, 100*r.Peak, r.Drops)
		}
		fmt.Fprintf(os.Stderr, "%s: %d looks, at most %.1f ms apart\n", name, len(samples), gap*1000)
	}
	return nil
}

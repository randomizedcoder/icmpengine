package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

// Sample is one reading of every counter, keyed by name. "t" is Unix time.
type Sample map[string]float64

const (
	clockTicks = 100  // USER_HZ on Linux
	pageSize   = 4096 // x86-64
)

// parseProcStat reads /proc/<pid>/stat. The command name may hold spaces and
// brackets, so fields are counted from the last ")".
func parseProcStat(line string, into Sample) error {
	i := strings.LastIndexByte(line, ')')
	if i < 0 {
		return fmt.Errorf("stat: no command name in %q", line)
	}
	f := strings.Fields(line[i+1:])
	// After the name: state is f[0], utime f[11], stime f[12], threads f[17], rss f[21].
	if len(f) < 22 {
		return fmt.Errorf("stat: %d fields after the command name, want at least 22", len(f))
	}
	for _, c := range []struct {
		name  string
		idx   int
		scale float64
	}{{"proc.utime_s", 11, 1.0 / clockTicks}, {"proc.stime_s", 12, 1.0 / clockTicks}, {"proc.threads", 17, 1}, {"proc.rss_bytes", 21, pageSize}} {
		v, err := strconv.ParseFloat(f[c.idx], 64)
		if err != nil {
			return fmt.Errorf("stat: field %s: %w", c.name, err)
		}
		into[c.name] = v * c.scale
	}
	return nil
}

// parseSNMP reads /proc/net/snmp: pairs of lines, names then values, each
// starting with "Proto:". Only the protocols in keep are stored, as
// "Proto.Name".
func parseSNMP(r io.Reader, keep map[string]bool, into Sample) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		names := strings.Fields(sc.Text())
		if !sc.Scan() {
			return fmt.Errorf("snmp: names line %q has no values line", sc.Text())
		}
		values := strings.Fields(sc.Text())
		if len(names) == 0 || len(names) != len(values) || names[0] != values[0] {
			return fmt.Errorf("snmp: names and values do not match for %q", sc.Text())
		}
		proto := strings.TrimSuffix(names[0], ":")
		if !keep[proto] {
			continue
		}
		for i := 1; i < len(names); i++ {
			v, err := strconv.ParseFloat(values[i], 64)
			if err != nil {
				return fmt.Errorf("snmp: %s.%s: %w", proto, names[i], err)
			}
			into[proto+"."+names[i]] = v
		}
	}
	return sc.Err()
}

// parseSNMP6 reads /proc/net/snmp6: "Name value" lines. Names starting with
// one of the prefixes are stored under their own name.
func parseSNMP6(r io.Reader, prefixes []string, into Sample) error {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) != 2 {
			continue
		}
		for _, p := range prefixes {
			if strings.HasPrefix(f[0], p) {
				v, err := strconv.ParseFloat(f[1], 64)
				if err != nil {
					return fmt.Errorf("snmp6: %s: %w", f[0], err)
				}
				into[f[0]] = v
				break
			}
		}
	}
	return sc.Err()
}

// parseSoftnet reads /proc/net/softnet_stat: one line of hex fields per CPU.
// It stores the sums over CPUs of packets processed, dropped (backlog full)
// and time squeezes (budget ran out).
func parseSoftnet(r io.Reader, into Sample) error {
	var processed, dropped, squeezed uint64
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 3 {
			return fmt.Errorf("softnet: %d fields, want at least 3", len(f))
		}
		for i, dst := range []*uint64{&processed, &dropped, &squeezed} {
			v, err := strconv.ParseUint(f[i], 16, 64)
			if err != nil {
				return fmt.Errorf("softnet: field %d: %w", i, err)
			}
			*dst += v
		}
	}
	into["softnet.processed"] = float64(processed)
	into["softnet.dropped"] = float64(dropped)
	into["softnet.time_squeeze"] = float64(squeezed)
	return sc.Err()
}

// parseMeminfo reads /proc/meminfo and stores MemAvailable in bytes.
func parseMeminfo(r io.Reader, into Sample) error {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 2 || f[0] != "MemAvailable:" {
			continue
		}
		v, err := strconv.ParseFloat(f[1], 64)
		if err != nil {
			return fmt.Errorf("meminfo: MemAvailable: %w", err)
		}
		into[keyMemAvailable] = v * 1024
		return sc.Err()
	}
	if err := sc.Err(); err != nil {
		return err
	}
	return errors.New("meminfo: no MemAvailable line")
}

const keyMemAvailable = "mem.available_bytes"

// Guard stops a test that is about to run the host out of memory. A prober
// that falls behind on raw sockets can fill the kernel with queued packets
// faster than any limit on the process notices.
type Guard struct {
	MinAvailBytes float64
	Trip          func(availBytes float64) // called once
	tripped       bool
}

func (g *Guard) check(s Sample) {
	if g == nil || g.tripped {
		return
	}
	if v, ok := s[keyMemAvailable]; ok && v < g.MinAvailBytes {
		g.tripped = true
		g.Trip(v)
	}
}

var (
	snmpKeep     = map[string]bool{"Ip": true, "Icmp": true, "IcmpMsg": true}
	snmp6Keep    = []string{"Icmp6", "Ip6InDiscards", "Ip6InAddrErrors", "Ip6InNoRoutes", "Ip6InDelivers"}
	exporterKeep = map[string]bool{
		"go_goroutines": true, "go_threads": true, "go_memstats_heap_inuse_bytes": true,
		"go_memstats_sys_bytes": true, "go_memstats_alloc_bytes_total": true, "go_memstats_mallocs_total": true,
		"go_gc_duration_seconds_sum": true, "go_gc_duration_seconds_count": true, "process_open_fds": true,
	}
)

// Collector samples one host. Pid and MetricsURL are optional.
type Collector struct {
	Pid        int
	MetricsURL string
	Root       string // "/proc" unless under test
	Guard      *Guard // optional
	client     *http.Client
}

// Sample takes one reading. A source that cannot be read is skipped and
// reported in the returned error; the sample still holds the others.
func (c *Collector) Sample(ctx context.Context) (Sample, error) {
	s := Sample{"t": float64(time.Now().UnixNano()) / 1e9}
	var firstErr error
	note := func(err error) {
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	dir := c.Root
	if dir == "" {
		dir = "/proc"
	}
	// Every file is opened under this directory and nowhere else.
	root, err := os.OpenRoot(dir)
	if err != nil {
		return s, err
	}
	defer root.Close()
	withFile := func(path string, fn func(io.Reader) error) {
		f, err := root.Open(path)
		if err != nil {
			note(err)
			return
		}
		defer f.Close()
		note(fn(f))
	}
	withFile("net/snmp", func(r io.Reader) error { return parseSNMP(r, snmpKeep, s) })
	withFile("net/snmp6", func(r io.Reader) error { return parseSNMP6(r, snmp6Keep, s) })
	withFile("net/softnet_stat", func(r io.Reader) error { return parseSoftnet(r, s) })
	withFile("meminfo", func(r io.Reader) error { return parseMeminfo(r, s) })
	if c.Pid > 0 {
		pid := strconv.Itoa(c.Pid)
		if b, err := root.ReadFile(pid + "/stat"); err != nil {
			note(err)
		} else {
			note(parseProcStat(string(b), s))
		}
		if ents, err := fs.ReadDir(root.FS(), pid+"/fd"); err != nil {
			note(err)
		} else {
			s["proc.fds"] = float64(len(ents))
		}
	}
	if c.MetricsURL != "" {
		if c.client == nil {
			c.client = &http.Client{Timeout: 900 * time.Millisecond}
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.MetricsURL, nil)
		if err != nil {
			note(err)
		} else if resp, err := c.client.Do(req); err != nil {
			note(err)
		} else {
			for k, v := range parseProm(resp.Body, exporterKeep) {
				s["exp."+k] = v
			}
			_ = resp.Body.Close()
		}
	}
	return s, firstErr
}

// Run writes one JSON sample per period to w until ctx is cancelled.
func (c *Collector) Run(ctx context.Context, period time.Duration, w io.Writer, errLog io.Writer) error {
	enc := json.NewEncoder(w)
	tick := time.NewTicker(period)
	defer tick.Stop()
	for {
		s, err := c.Sample(ctx)
		if err != nil && ctx.Err() == nil {
			fmt.Fprintln(errLog, "collect:", err)
		}
		if err := enc.Encode(s); err != nil {
			return err
		}
		c.Guard.check(s)
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
	}
}

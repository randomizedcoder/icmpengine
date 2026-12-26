package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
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

// keyClockRate is how far the system clock's rate is set off, in parts per
// million. netem times its delays by that clock, so a clock being steered hard
// (by phc2sys, for one) makes them longer or shorter than asked for.
const keyClockRate = "clock.rate_ppm"

// ratePPM turns adjtimex's two rate settings into one: the length of a tick,
// 10,000 us at the normal rate, and a frequency offset in ppm with 16
// fractional bits.
func ratePPM(tick, freq int64) float64 {
	return float64(tick-10000)*100 + float64(freq)/65536
}

// parseICMPSockets reads /proc/net/icmp or /proc/net/icmp6: one line per ping
// socket, after a header. It stores, under prefix, the sum of the "drops"
// column (the last; datagrams the socket's receive queue had no room for)
// and the largest receive queue in bytes (the part after ":" of rx_queue,
// hex).
func parseICMPSockets(r io.Reader, prefix string, into Sample) error {
	sc := bufio.NewScanner(r)
	if !sc.Scan() {
		if err := sc.Err(); err != nil {
			return err
		}
		return fmt.Errorf("%s: no header line", prefix)
	}
	var drops, rxMax uint64
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 0 {
			continue
		}
		if len(f) < 5 {
			return fmt.Errorf("%s: %d fields, want at least 5", prefix, len(f))
		}
		d, err := strconv.ParseUint(f[len(f)-1], 10, 64)
		if err != nil {
			return fmt.Errorf("%s: drops: %w", prefix, err)
		}
		drops += d
		_, rxHex, ok := strings.Cut(f[4], ":")
		if !ok {
			return fmt.Errorf("%s: queue field %q has no \":\"", prefix, f[4])
		}
		rx, err := strconv.ParseUint(rxHex, 16, 64)
		if err != nil {
			return fmt.Errorf("%s: rx_queue: %w", prefix, err)
		}
		rxMax = max(rxMax, rx)
	}
	into[prefix+".sock_drops"] = float64(drops)
	into[prefix+".rxq_max_bytes"] = float64(rxMax)
	return sc.Err()
}

// parseCPUSoftirq reads /proc/stat and stores the softirq time of every CPU,
// "cpuN.softirq_s", and of all CPUs together, "cpu.softirq_s". softirq is
// the seventh field after the name.
func parseCPUSoftirq(r io.Reader, into Sample) error {
	sc := bufio.NewScanner(r)
	found := false
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 8 || !strings.HasPrefix(f[0], "cpu") {
			continue
		}
		v, err := strconv.ParseFloat(f[7], 64)
		if err != nil {
			return fmt.Errorf("stat: %s softirq: %w", f[0], err)
		}
		into[f[0]+".softirq_s"] = v / clockTicks // "cpu" is all CPUs together
		found = true
	}
	if err := sc.Err(); err != nil {
		return err
	}
	if !found {
		return errors.New("stat: no cpu lines")
	}
	return nil
}

// nicKeep are the ethtool -S counters of a ConnectX-4 Lx (mlx5) that show
// whether the NIC kept up: packets on the wire, and packets dropped for want
// of a receive buffer or by the port.
var nicKeep = map[string]bool{
	"rx_packets_phy": true, "tx_packets_phy": true, "rx_out_of_buffer": true,
	"rx_discards_phy": true, "tx_discards_phy": true, "rx_packets": true, "tx_packets": true,
}

// parseEthtool reads "ethtool -S" output, "     name: value" lines, and
// stores the counters in keep as "nic.<iface>.<name>".
func parseEthtool(r io.Reader, iface string, keep map[string]bool, into Sample) error {
	sc := bufio.NewScanner(r)
	n := 0
	for sc.Scan() {
		name, val, ok := strings.Cut(strings.TrimSpace(sc.Text()), ":")
		if !ok || !keep[name] {
			continue
		}
		v, err := strconv.ParseFloat(strings.TrimSpace(val), 64)
		if err != nil {
			return fmt.Errorf("ethtool %s: %s: %w", iface, name, err)
		}
		into["nic."+iface+"."+name] = v
		n++
	}
	if err := sc.Err(); err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("ethtool %s: none of the counters", iface)
	}
	return nil
}

// parseQdiscs reads "tc -s -j qdisc show dev X" and stores, for every netem
// queue, how many packets are in it, how many it holds, and how many it
// dropped, as "qdisc.<iface>.<handle>.<name>". Without netem it stores
// nothing.
func parseQdiscs(r io.Reader, iface string, into Sample) error {
	var qdiscs []struct {
		Kind    string  `json:"kind"`
		Handle  string  `json:"handle"`
		Drops   float64 `json:"drops"`
		Qlen    float64 `json:"qlen"`
		Options struct {
			Limit float64 `json:"limit"`
		} `json:"options"`
	}
	if err := json.NewDecoder(r).Decode(&qdiscs); err != nil {
		return fmt.Errorf("tc %s: %w", iface, err)
	}
	for _, q := range qdiscs {
		if q.Kind != "netem" {
			continue
		}
		if q.Options.Limit <= 0 {
			return fmt.Errorf("tc %s: netem %s has no limit", iface, q.Handle)
		}
		key := "qdisc." + iface + "." + strings.TrimSuffix(q.Handle, ":") + "."
		into[key+"qlen"], into[key+"limit"], into[key+"drops"] = q.Qlen, q.Options.Limit, q.Drops
	}
	return nil
}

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
		// From ieload (bench/load).
		"ieload_gc_cpu_seconds_total": true, "ieload_gc_cycles_total": true, "ieload_heap_objects_bytes": true,
		"ieload_sched_latency_p99_seconds": true, "ieload_rejected_replies_total": true, "ieload_late_replies_total": true,
		// Read delays: all, and those up to about 1 ms and 16 ms.
		"ieload_read_delay_seconds_count": true, `ieload_read_delay_seconds_bucket{le="0.001024"}`: true,
		`ieload_read_delay_seconds_bucket{le="0.016384"}`: true,
		// Write delays, the same.
		"ieload_write_delay_seconds_count": true, `ieload_write_delay_seconds_bucket{le="0.001024"}`: true,
		`ieload_write_delay_seconds_bucket{le="0.016384"}`: true,
	}
)

// Collector samples one host. Pid, MetricsURL and Ifaces are optional.
type Collector struct {
	Pid        int
	MetricsURL string
	Root       string   // "/proc" unless under test
	Guard      *Guard   // optional
	Ifaces     []string // NICs whose ethtool -S counters are sampled
	Ethtool    string   // ethtool binary; "ethtool" if empty
	Tc         string   // tc binary, to sample the netem queues of Ifaces; empty for not
	// NoPingSockets leaves out the list of ping sockets, and with it their
	// drops and receive queues. The kernel holds its one lock for all ping
	// sockets while it writes the list. With thousands of sockets that takes
	// so long that a process which opens and closes them is held up.
	NoPingSockets bool
	client        *http.Client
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
	if !c.NoPingSockets {
		withFile("net/icmp", func(r io.Reader) error { return parseICMPSockets(r, "icmp", s) })
		withFile("net/icmp6", func(r io.Reader) error { return parseICMPSockets(r, "icmp6", s) })
	}
	withFile("stat", func(r io.Reader) error { return parseCPUSoftirq(r, s) })
	if ppm, ok, err := clockRate(); err != nil {
		note(fmt.Errorf("adjtimex: %w", err))
	} else if ok {
		s[keyClockRate] = ppm
	}
	for _, iface := range c.Ifaces {
		note(c.sampleNIC(ctx, iface, s))
		if c.Tc != "" {
			note(c.sampleQdiscs(ctx, iface, s))
		}
	}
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

// sampleNIC runs ethtool -S for one interface.
func (c *Collector) sampleNIC(ctx context.Context, iface string, into Sample) error {
	bin := c.Ethtool
	if bin == "" {
		bin = "ethtool"
	}
	ctx, cancel := context.WithTimeout(ctx, 900*time.Millisecond)
	defer cancel()
	out, err := exec.CommandContext(ctx, bin, "-S", iface).Output() // #nosec G204 -- the operator names the binary and interface
	if err != nil {
		return fmt.Errorf("ethtool -S %s: %w", iface, err)
	}
	return parseEthtool(bytes.NewReader(out), iface, nicKeep, into)
}

// sampleQdiscs runs tc for one interface.
func (c *Collector) sampleQdiscs(ctx context.Context, iface string, into Sample) error {
	ctx, cancel := context.WithTimeout(ctx, 900*time.Millisecond)
	defer cancel()
	out, err := exec.CommandContext(ctx, c.Tc, "-s", "-j", "qdisc", "show", "dev", iface).Output() // #nosec G204 -- the operator names the binary and interface
	if err != nil {
		return fmt.Errorf("tc qdisc show dev %s: %w", iface, err)
	}
	return parseQdiscs(bytes.NewReader(out), iface, into)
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

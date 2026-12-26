// Command bbcmp is the test tool for docs/blackbox-comparison.md: an
// open-loop driver for blackbox_exporter, a counter collector, the test
// matrix, and the report over finished runs.
package main

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var err error
	switch os.Args[1] {
	case "drive":
		err = cmdDrive(ctx, os.Args[2:])
	case "collect":
		err = cmdCollect(ctx, os.Args[2:])
	case "rxq":
		err = cmdRxq(ctx, os.Args[2:])
	case "rises":
		err = cmdRises(os.Args[2:])
	case "tries":
		err = cmdTries(os.Args[2:])
	case "matrix":
		err = cmdMatrix(os.Args[2:])
	case "report":
		err = cmdReport(os.Args[2:])
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "bbcmp:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: bbcmp drive|collect|rxq|rises|tries|matrix|report [flags]")
	os.Exit(2)
}

func cmdDrive(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("drive", flag.ExitOnError)
	var (
		baseURL  = fs.String("url", "http://127.0.0.1:9115", "exporter address")
		module   = fs.String("module", "icmp", "blackbox module")
		live     = fs.String("live", "10.20.0.0/16", "prefix of targets that answer")
		dead     = fs.String("dead", "10.21.0.0/16", "prefix of targets that never answer")
		n        = fs.Int("targets", 1000, "number of targets")
		deadPct  = fs.Int("dead-pct", 0, "share of targets taken from the dead prefix")
		interval = fs.Duration("interval", 15*time.Second, "scrape interval")
		warmup   = fs.Duration("warmup", 30*time.Second, "time before measuring starts")
		measure  = fs.Duration("measure", 120*time.Second, "measured time")
		timeout  = fs.Duration("timeout", 10*time.Second, "scrape timeout sent to the exporter")
		logPath  = fs.String("log", "", "per-request log, gzip CSV; empty for none")
		out      = fs.String("summary", "", "summary JSON file; empty for standard output")
		fdTable  = fs.Int("fd-table", 0, "size the file descriptor table for this many descriptors at start; 0 leaves it to grow")
	)
	_ = fs.Parse(args)
	if err := growFDTable(*fdTable); err != nil {
		return fmt.Errorf("fd-table: %w", err)
	}

	livePrefix, err := netip.ParsePrefix(*live)
	if err != nil {
		return err
	}
	deadPrefix, err := netip.ParsePrefix(*dead)
	if err != nil {
		return err
	}
	targets, err := buildTargets(livePrefix, deadPrefix, *n, *deadPct)
	if err != nil {
		return err
	}
	cfg := DriveConfig{
		BaseURL: *baseURL, Module: *module, Targets: targets,
		Interval: *interval, Warmup: *warmup, Measure: *measure, Timeout: *timeout,
	}
	if *logPath != "" {
		f, err := os.Create(*logPath)
		if err != nil {
			return err
		}
		defer f.Close()
		zw := gzip.NewWriter(f)
		defer zw.Close()
		bw := bufio.NewWriterSize(zw, 1<<20)
		defer bw.Flush()
		cfg.Log = bw
	}
	sum, driveErr := Drive(ctx, cfg)
	b, err := json.MarshalIndent(sum, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if *out == "" {
		_, err = os.Stdout.Write(b)
	} else {
		err = os.WriteFile(*out, b, 0o600)
	}
	return errors.Join(driveErr, err)
}

func cmdCollect(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("collect", flag.ExitOnError)
	var (
		pid     = fs.Int("pid", 0, "process to sample; 0 for kernel counters only")
		metrics = fs.String("metrics", "", "exporter /metrics address; empty for none")
		period  = fs.Duration("period", time.Second, "time between samples")
		out     = fs.String("out", "", "output file, one JSON sample per line; empty for standard output")
		killMB  = fs.Int("kill-below-mb", 0, "kill -pid when available memory falls below this; 0 for never")
		abort   = fs.String("abort-file", "", "file that records why -pid was killed")
		ifaces  = fs.String("ifaces", "", "comma-separated NICs whose ethtool -S counters are sampled; empty for none")
		ethtool = fs.String("ethtool", "ethtool", "ethtool binary")
		tc      = fs.String("tc", "", "tc binary, to sample the netem queues of -ifaces; empty for not")
		noPing  = fs.Bool("no-ping-sockets", false, "do not read the list of ping sockets: that holds up a process with thousands of them")
	)
	_ = fs.Parse(args)
	w := os.Stdout
	if *out != "" {
		f, err := os.Create(*out)
		if err != nil {
			return err
		}
		defer f.Close()
		w = f
	}
	c := &Collector{Pid: *pid, MetricsURL: *metrics, Ethtool: *ethtool, Tc: *tc, NoPingSockets: *noPing}
	if *ifaces != "" {
		c.Ifaces = strings.Split(*ifaces, ",")
	}
	if *killMB > 0 && *pid > 0 {
		c.Guard = &Guard{MinAvailBytes: float64(*killMB) * (1 << 20), Trip: func(avail float64) {
			msg := fmt.Sprintf("exporter killed: host memory available fell to %.0f MB", avail/(1<<20))
			fmt.Fprintln(os.Stderr, "collect:", msg)
			if err := syscall.Kill(*pid, syscall.SIGKILL); err != nil {
				msg += " (kill failed: " + err.Error() + ")"
			}
			if *abort != "" {
				_ = os.WriteFile(*abort, []byte(msg+"\n"), 0o600)
			}
		}}
	}
	return c.Run(ctx, *period, w, os.Stderr)
}

func cmdMatrix(args []string) error {
	fs := flag.NewFlagSet("matrix", flag.ExitOnError)
	var (
		row = fs.String("row", "", "print this row as shell assignments; empty for the whole matrix")
		ids = fs.Bool("ids", false, "print only the row ids")
		mix = fs.String("mix", "", "print the bands of this mix: band, delay ms, jitter ms, loss %")
	)
	_ = fs.Parse(args)
	if *mix != "" {
		bands, ok := FindMix(*mix)
		if !ok {
			return fmt.Errorf("no mix %q", *mix)
		}
		WriteMix(os.Stdout, bands)
		return nil
	}
	if *row != "" {
		r, ok := FindRow(*row)
		if !ok {
			return fmt.Errorf("no row %q", *row)
		}
		if err := r.Validate(); err != nil {
			return err
		}
		r.WriteEnv(os.Stdout)
		return nil
	}
	if *ids {
		for _, r := range Matrix() {
			fmt.Println(r.ID)
		}
		return nil
	}
	WriteMarkdown(os.Stdout, Matrix())
	return nil
}

func cmdReport(args []string) error {
	fs := flag.NewFlagSet("report", flag.ExitOnError)
	var (
		root    = fs.String("dir", "results", "directory holding run directories")
		csvPath = fs.String("csv", "", "write the CSV here; empty for standard output")
		mdPath  = fs.String("summary", "", "write the Markdown summary here; empty for none")
	)
	_ = fs.Parse(args)
	runs, err := loadRuns(*root)
	if err != nil {
		return err
	}
	w := os.Stdout
	if *csvPath != "" {
		f, err := os.Create(*csvPath)
		if err != nil {
			return err
		}
		defer f.Close()
		w = f
	}
	WriteCSV(w, runs)
	if *mdPath != "" {
		f, err := os.Create(*mdPath)
		if err != nil {
			return err
		}
		defer f.Close()
		WriteSummary(f, runs)
	}
	return nil
}

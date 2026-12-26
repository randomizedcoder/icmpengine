// Command ieload is the load tool for docs/engine-load.md: it runs
// icmpengine in its own process against many targets, with no HTTP or
// metrics path in the way, and reports the rate, RTT and correctness. It
// also prints the test matrix, builds the report over finished runs, and judges
// the auto-sockets experiment.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	_ "net/http/pprof" //nolint:gosec // served on loopback only (-listen)
	"net/netip"
	"os"
	"os/signal"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/randomizedcoder/icmpengine"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var err error
	switch os.Args[1] {
	case "run":
		err = cmdRun(ctx, os.Args[2:])
	case "matrix":
		err = cmdMatrix(os.Args[2:])
	case "judge":
		err = cmdJudge(os.Args[2:])
	case "cycles":
		err = cmdCycles(os.Args[2:], os.Stdout, os.Stderr)
	case "slow-sends":
		err = cmdSlowSends(os.Args[2:], os.Stdout)
	case "report":
		err = cmdReport(os.Args[2:])
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "ieload:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: ieload run|matrix|report|judge|cycles|slow-sends [flags]")
	os.Exit(2)
}

func parseBackend(s string) (icmpengine.Backend, error) {
	for _, b := range []icmpengine.Backend{
		icmpengine.BackendHeap, icmpengine.BackendBTree, icmpengine.BackendDaryHeap,
		icmpengine.BackendRadix, icmpengine.BackendPairing, icmpengine.BackendTimingWheel,
	} {
		if b.String() == s {
			return b, nil
		}
	}
	return 0, fmt.Errorf("unknown backend %q", s)
}

func parsePrefixes(s string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, f := range strings.Split(s, ",") {
		if f = strings.TrimSpace(f); f == "" {
			continue
		}
		p, err := netip.ParsePrefix(f)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

func cmdRun(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	var (
		live        = fs.String("live", "10.20.0.0/16", "comma-separated prefixes of targets that answer; targets are spread over them in turn")
		dead        = fs.String("dead", "10.21.0.0/16", "prefix of targets that never answer")
		n           = fs.Int("targets", 1000, "number of targets")
		deadPct     = fs.Int("dead-pct", 0, "share of targets from the dead prefix")
		family      = fs.Int("family", 4, "4, 6 or 46 (the live prefixes hold both)")
		count       = fs.Int("count", 1000, "echo requests per Ping call")
		interval    = fs.Duration("interval", 0, "interval between echo requests to one target; 0 for a closed loop")
		timeout     = fs.Duration("timeout", 100*time.Millisecond, "timeout per echo request")
		timeouts    = fs.String("timeouts", "", "comma-separated timeouts instead of -timeout: each Ping takes one at random, the same ones in every run")
		payload     = fs.Int("payload", icmpengine.DefaultPayloadSize, "ICMP payload bytes")
		warmup      = fs.Duration("warmup", 10*time.Second, "time before measuring starts")
		measure     = fs.Duration("measure", 60*time.Second, "measured time")
		mix         = fs.String("mix", "", "mix of RTT bands on the responder, for the RTT floors")
		delayMS     = fs.Int("delay-ms", 0, "netem delay on the responder, for the RTT floor")
		jitterMS    = fs.Int("jitter-ms", 0, "netem jitter on the responder, for the RTT floor")
		receivers   = fs.Int("receivers", 2, "receiver goroutines per socket")
		sockets     = fs.Int("sockets", 1, "ICMP sockets per family")
		auto        = fs.Int("auto-sockets", 0, "let the engine choose the sockets per family, up to this many, instead of -sockets")
		burst       = fs.Int("burst-pct", 0, "only this share of the targets pings all the time, the others in the middle third of the measured time; 0 for all")
		burstPeriod = fs.Duration("burst-period", 0, "with -burst-pct: the others ping every other period of this length instead")
		burstOn     = fs.Duration("burst-on", 0, "with -burst-pct and -burst-off: cycles of a burst of this length and a light load instead, from the start of the measured time")
		burstOff    = fs.Duration("burst-off", 0, "the length of the light load in each cycle")
		backend     = fs.String("backend", "dary", "expiry backend")
		listen      = fs.String("listen", "127.0.0.1:9116", "address for /metrics and /debug/pprof (loopback: pprof has no auth); empty for none")
		mutexFrac   = fs.Int("mutex-fraction", 0, "runtime.SetMutexProfileFraction; 0 for off")
		blockRate   = fs.Int("block-rate-ns", 0, "runtime.SetBlockProfileRate; 0 for off")
		closeAt     = fs.Duration("close-after", 0, "call Engine.Close this long into the measured time; 0 for never")
		out         = fs.String("summary", "", "summary JSON file; empty for standard output")
		linger      = fs.Duration("linger", 0, "stay up this long after the run, so the collector samples the end of the measured time")
		logLevel    = fs.String("log", "warn", "engine log level: debug, info, warn, error")
		kts         = fs.Bool("kernel-timestamps", true, "time replies by the kernel's receive timestamp, not when read")
		rxBatch     = fs.Int("receive-batch", 0, "replies read per system call (recvmmsg); 0 for the engine's default")
	)
	_ = fs.Parse(args)

	livePrefixes, err := parsePrefixes(*live)
	if err != nil {
		return err
	}
	each := []time.Duration{*timeout}
	if *timeouts != "" {
		if each, err = parseTimeouts(*timeouts); err != nil {
			return err
		}
	}
	var deadPrefix netip.Prefix
	if *dead != "" {
		if deadPrefix, err = netip.ParsePrefix(*dead); err != nil {
			return err
		}
	}
	targets, err := buildTargets(livePrefixes, deadPrefix, *n, *deadPct, *family)
	if err != nil {
		return err
	}
	b, err := parseBackend(*backend)
	if err != nil {
		return err
	}
	floors := Row{Mix: *mix, DelayMS: *delayMS, JitterMS: *jitterMS}.Floors()
	if *mix != "" {
		if _, ok := FindMix(*mix); !ok {
			return fmt.Errorf("unknown mix %q", *mix)
		}
	}

	var level slog.Level
	if err := level.UnmarshalText([]byte(*logLevel)); err != nil {
		return err
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
	has4, has6 := false, false
	for _, p := range append(livePrefixes, deadPrefix) {
		if !p.IsValid() {
			continue
		}
		has4 = has4 || p.Addr().Is4()
		has6 = has6 || p.Addr().Is6()
	}
	ktsOpts, err := kernelTimestamps(*kts)
	if err != nil {
		return err
	}
	batchOpts, err := receiveBatch(*rxBatch)
	if err != nil {
		return err
	}
	given := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { given[f.Name] = true })
	if !given["auto-sockets"] {
		auto = nil
	}
	sockOpts, err := socketOptions(*sockets, given["sockets"], auto)
	if err != nil {
		return err
	}
	ktsOpts = append(append(ktsOpts, batchOpts...), sockOpts...)
	eng, err := icmpengine.New(append([]icmpengine.Option{
		icmpengine.WithLogger(logger),
		icmpengine.WithTimeout(slices.Max(each)),
		icmpengine.WithReceivers(*receivers, *receivers),
		icmpengine.WithExpiryBackend(b),
		icmpengine.WithIPv4(has4),
		icmpengine.WithIPv6(has6),
	}, ktsOpts...)...)
	if err != nil {
		return err
	}
	if err := eng.Start(ctx); err != nil {
		return err
	}
	defer func() { _ = eng.Close() }()

	runtime.SetMutexProfileFraction(*mutexFrac)
	runtime.SetBlockProfileRate(*blockRate)
	if *listen != "" {
		ln, err := net.Listen("tcp", *listen)
		if err != nil {
			return err
		}
		http.Handle("/metrics", metricsHandler(eng))
		srv := &http.Server{ReadHeaderTimeout: 5 * time.Second}
		go func() { _ = srv.Serve(ln) }()
		defer srv.Close()
	}

	cfg := RunConfig{
		Targets: targets, Count: *count, Interval: *interval, Timeouts: each, Payload: *payload,
		Warmup: *warmup, Measure: *measure, Floors: floors, CloseAfter: *closeAt, Close: eng.Close,
		Burst: Burst{Pct: *burst, Period: *burstPeriod, On: *burstOn, Off: *burstOff},
	}
	sum, runErr := Run(ctx, eng, cfg)
	if *linger > 0 {
		sleepUntil(ctx, time.Now().Add(*linger))
	}
	enc, err := json.MarshalIndent(sum, "", "  ")
	if err != nil {
		return err
	}
	enc = append(enc, '\n')
	if *out == "" {
		_, err = os.Stdout.Write(enc)
	} else {
		err = os.WriteFile(*out, enc, 0o600)
	}
	return errors.Join(runErr, err)
}

func cmdMatrix(args []string) error {
	fs := flag.NewFlagSet("matrix", flag.ExitOnError)
	var (
		row = fs.String("row", "", "print this row as shell assignments; empty for the whole matrix")
		ids = fs.Bool("ids", false, "print only the row ids")
		mix = fs.String("mix", "", "print the bands of this mix: band, delay ms, jitter ms, loss %")
	)
	_ = fs.Parse(args)
	switch {
	case *mix != "":
		bands, ok := FindMix(*mix)
		if !ok {
			return fmt.Errorf("no mix %q", *mix)
		}
		WriteMix(os.Stdout, bands)
	case *row != "":
		r, ok := FindRow(*row)
		if !ok {
			return fmt.Errorf("no row %q", *row)
		}
		if err := r.Validate(); err != nil {
			return err
		}
		r.WriteEnv(os.Stdout)
	case *ids:
		for _, r := range Matrix() {
			fmt.Println(r.ID)
		}
	default:
		WriteMarkdown(os.Stdout, Matrix())
	}
	return nil
}

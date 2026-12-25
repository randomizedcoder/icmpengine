package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/pkg/profile"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/randomizedcoder/icmpengine"
)

var (
	// Passed by "go build -ldflags" for the show version
	tag    string
	commit string
	date   string
)

func main() {
	dest := flag.String("dest", "127.0.0.1,::1", "Destination IPs to ping, comma separated, e.g. 8.8.8.8,8.8.4.4")
	count := flag.Int("count", 10, "Count of icmps to send.")
	interval := flag.Duration("interval", 10*time.Millisecond, "Interval between icmp echo request messages sent.")
	timeout := flag.Duration("timeout", 200*time.Millisecond, "Timeout to wait for an echo response before declaring it dropped.")
	readDeadline := flag.Duration("readDeadline", 3*time.Second, "Receiver socket read deadline. Bounds how quickly shutdown is noticed.")
	r4 := flag.Int("rPP4", 2, "Receivers per IPv4 socket")
	r6 := flag.Int("rPP6", 2, "Receivers per IPv6 socket")
	sockets := flag.Int("sockets", 0, "ICMP sockets per address family (1-64; 0 = by the load)")
	autoSockets := flag.Int("auto-sockets", 0, "Let the engine choose the number of sockets by its load, up to this many (1-64; 0 = the default of 4, or as -sockets says)")
	splayReceivers := flag.Bool("splay", false, "Splay the receiver start times")
	concurrency := flag.Int("concurrency", 0, "Max concurrent pingers (0 = one per destination)")
	backend := flag.String("backend", "dary", "Expiry-tracking backend: heap, btree, dary, radix, pairing or wheel")
	size := flag.Int("size", icmpengine.DefaultPayloadSize, "ICMP payload size in bytes appended after the 8-byte header (like ping -s)")
	dscp := flag.Int("dscp", 0, "DSCP class 0-63 to mark echo requests (IPv4 ToS / IPv6 Traffic Class)")
	ttl := flag.Int("ttl", 64, "IPv4 TTL / IPv6 hop limit for echo requests (1-255; 0 = kernel default)")
	source := flag.String("source", "", "Source IP address to bind (multi-homed hosts); empty = wildcard")
	df := flag.Bool("df", false, "Set the Don't-Fragment bit (Linux only; path-MTU discovery)")

	version := flag.Bool("version", false, "show version")
	logLevel := flag.String("log", "info", "Log level: debug, info, warn, error")
	promBind := flag.String("promBind", ":8889", "Prometheus /metrics HTTP bind socket")
	promPath := flag.String("promPath", "/metrics", "Prometheus metrics path")
	pprof := flag.String("pprof", "", "enable profiling mode, options [cpu, mem, mutex, block, trace]")

	flag.Parse()

	if *version {
		fmt.Println("icmpengine\ttag:", tag, "\tcommit:", commit, "\tcompile date(UTC):", date)
		os.Exit(0)
	}

	// ICMP sequence numbers are uint16; bound the count.
	if *count < 0 || *count > math.MaxUint16 {
		fmt.Fprintf(os.Stderr, "count must be between 0 and %d (icmp sequence is uint16)\n", math.MaxUint16)
		os.Exit(2)
	}

	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: parseLevel(*logLevel)}))

	defer startProfiling(*pprof)()

	startPrometheus(logger, *promBind, *promPath)

	// Shut down cleanly on SIGINT/SIGTERM.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	expiryBackend, err := parseBackend(*backend)
	if err != nil {
		logger.Error("bad -backend", "err", err)
		os.Exit(2)
	}

	opts := []icmpengine.Option{
		icmpengine.WithLogger(logger),
		icmpengine.WithTimeout(*timeout),
		icmpengine.WithReadDeadline(*readDeadline),
		icmpengine.WithReceivers(*r4, *r6),
		icmpengine.WithSplayReceivers(*splayReceivers),
		icmpengine.WithExpiryBackend(expiryBackend),
		icmpengine.WithDSCP(*dscp),
		icmpengine.WithTTL(*ttl),
		icmpengine.WithDontFragment(*df),
	}
	if *sockets != 0 {
		opts = append(opts, icmpengine.WithSockets(*sockets))
	}
	if *autoSockets != 0 {
		opts = append(opts, icmpengine.WithAutoSockets(*autoSockets)) // after WithSockets: it wins
	}
	if *source != "" {
		srcAddr, perr := netip.ParseAddr(*source)
		if perr != nil {
			logger.Error("bad -source", "err", perr)
			os.Exit(2)
		}
		opts = append(opts, icmpengine.WithSource(srcAddr))
	}

	eng, err := startEngine(ctx, opts)
	if err != nil {
		logger.Error("engine", "err", err)
		os.Exit(1)
	}
	defer func() {
		if err := eng.Close(); err != nil {
			logger.Error("engine closed with error", "err", err)
		}
	}()

	targets, err := parseTargets(*dest, *count, *interval, *size)
	if err != nil {
		logger.Error("bad destination", "err", err)
		os.Exit(1)
	}

	results, err := eng.PingAll(ctx, *concurrency, targets)
	if err != nil {
		logger.Error("ping", "err", err)
	}
	for i := range results {
		printResult(&results[i])
	}
}

// startEngine creates an engine and starts it.
func startEngine(ctx context.Context, opts []icmpengine.Option) (*icmpengine.Engine, error) {
	eng, err := icmpengine.New(opts...)
	if err != nil {
		return nil, fmt.Errorf("creating engine: %w", err)
	}
	if err := eng.Start(ctx); err != nil {
		return nil, fmt.Errorf("starting engine: %w", err)
	}
	return eng, nil
}

// printResult writes one destination's summary line, then its reply TTL,
// path MTU and ICMP errors when there are any.
func printResult(r *icmpengine.Result) {
	loss := 0.0
	if r.Count > 0 {
		loss = 100 * float64(r.Failures) / float64(r.Count)
	}
	fmt.Printf("%-39s sent=%d success=%d loss=%.1f%% min=%s mean=%s max=%s stddev=%s\n",
		r.IP, r.Count, r.Successes, loss, r.Min, r.Mean, r.Max, r.StdDev)
	if len(r.HopLimits) > 0 && r.HopLimits[0] >= 0 {
		fmt.Printf("%-39s reply-ttl=%d\n", "", r.HopLimits[0])
	}
	if r.PathMTU > 0 {
		fmt.Printf("%-39s path-mtu=%d\n", "", r.PathMTU)
	}
	for _, ie := range r.ICMPErrors {
		fmt.Printf("%-39s %s\n", "", ie.Error())
	}
}

// startPrometheus serves the metrics endpoint in the background.
func startPrometheus(logger *slog.Logger, bind, path string) {
	http.Handle(path, promhttp.HandlerFor(
		prometheus.DefaultGatherer,
		promhttp.HandlerOpts{EnableOpenMetrics: true},
	))
	srv := &http.Server{Addr: bind, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			logger.Error("prometheus http listener failed", "err", err)
		}
	}()
	logger.Info("prometheus listener started", "bind", bind, "path", path)
}

// parseTargets builds the PingAll target list from a comma-separated dest list.
func parseTargets(dest string, count int, interval time.Duration, size int) ([]icmpengine.Target, error) {
	var targets []icmpengine.Target
	for ip := range strings.SplitSeq(dest, ",") {
		addr, err := netip.ParseAddr(strings.TrimSpace(ip))
		if err != nil {
			return nil, fmt.Errorf("%q: %w", ip, err)
		}
		targets = append(targets, icmpengine.Target{
			Addr:     addr,
			Count:    count,
			Interval: interval,
			Options:  []icmpengine.PingOption{icmpengine.SortRTTs(), icmpengine.PayloadSize(size)},
		})
	}
	return targets, nil
}

// startProfiling begins the requested pkg/profile mode and returns a stop func
// to defer. An empty/unknown mode is a no-op.
// e.g. ./icmpengine -pprof cpu ; go tool pprof -http=":8081" icmpengine cpu.pprof
func startProfiling(mode string) func() {
	var p interface{ Stop() }
	switch mode {
	case "cpu":
		p = profile.Start(profile.CPUProfile, profile.ProfilePath("."))
	case "mem":
		p = profile.Start(profile.MemProfile, profile.ProfilePath("."))
	case "mutex":
		p = profile.Start(profile.MutexProfile, profile.ProfilePath("."))
	case "block":
		p = profile.Start(profile.BlockProfile, profile.ProfilePath("."))
	case "trace":
		p = profile.Start(profile.TraceProfile, profile.ProfilePath("."))
	default:
		return func() {}
	}
	return p.Stop
}

// parseBackend maps a backend string to an icmpengine.Backend.
func parseBackend(s string) (icmpengine.Backend, error) {
	switch strings.ToLower(s) {
	case "heap", "":
		return icmpengine.BackendHeap, nil
	case "btree":
		return icmpengine.BackendBTree, nil
	case "dary":
		return icmpengine.BackendDaryHeap, nil
	case "radix":
		return icmpengine.BackendRadix, nil
	case "pairing":
		return icmpengine.BackendPairing, nil
	case "wheel":
		return icmpengine.BackendTimingWheel, nil
	default:
		return 0, fmt.Errorf("unknown backend %q (want heap, btree, dary, radix, pairing or wheel)", s)
	}
}

// parseLevel maps a log-level string to a slog.Level.
func parseLevel(s string) slog.Level {
	switch strings.ToLower(s) {
	case "debug":
		return slog.LevelDebug
	case "warn", "warning":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

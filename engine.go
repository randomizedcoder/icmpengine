// Package icmpengine sends non-privileged ICMP echo requests and receives the
// replies concurrently, without blocking on per-packet timeouts. It is designed
// to be embedded in other Go programs.
//
// Non-privileged ICMP uses IPPROTO_ICMP sockets (see
// https://lwn.net/Articles/422330/). On Linux this requires the ping group
// range sysctl to include the running user's gid, e.g.:
//
//	sudo sysctl -w net.ipv4.ping_group_range="0 2147483647"
//
// Typical use:
//
//	eng, err := icmpengine.New(icmpengine.WithLogger(logger))
//	if err != nil { ... }
//	if err := eng.Start(ctx); err != nil { ... }
//	defer eng.Close()
//	res, err := eng.Ping(ctx, netip.MustParseAddr("8.8.8.8"), 10, 100*time.Millisecond)
package icmpengine

import (
	"context"
	crand "crypto/rand"
	"errors"
	"fmt"
	"io"
	"log/slog"
	mrand "math/rand/v2"
	"net/netip"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/icmp"
)

// Sentinel errors returned by the engine.
var (
	// ErrNotStarted is returned by Ping when the engine has not been Started
	// (or has already been Closed).
	ErrNotStarted = errors.New("icmpengine: engine not started")
	// ErrAlreadyStarted is returned by Start when called more than once.
	ErrAlreadyStarted = errors.New("icmpengine: engine already started")
	// ErrCountRange is returned by Ping when count is outside [0, 65535]
	// (ICMP sequence numbers are 16 bits).
	ErrCountRange = errors.New("icmpengine: count out of range [0,65535]")
	// ErrDuplicatePing was returned by Ping when another Ping to the same
	// address was already in flight on this engine.
	//
	// Deprecated: Pings to one address may now run at the same time, so
	// this error is no longer returned.
	ErrDuplicatePing = errors.New("icmpengine: address already being pinged")
	// ErrInvalidAddr is returned by Ping when the destination address is not
	// a valid IPv4 or IPv6 address.
	ErrInvalidAddr = errors.New("icmpengine: invalid destination address")
	// ErrTimeoutRange is returned by Ping when a PingTimeout value is negative.
	ErrTimeoutRange = errors.New("icmpengine: ping timeout must be >= 0")
	// ErrPayloadSizeRange is returned by Ping when a PayloadSize value is
	// outside [0, maxPayloadSize].
	ErrPayloadSizeRange = errors.New("icmpengine: payload size out of range [0,65500]")
	// ErrDSCPRange is returned by Ping when a DSCP value is outside [0, 63].
	ErrDSCPRange = errors.New("icmpengine: dscp out of range [0,63]")
	// ErrTTLRange is returned by New when a WithTTL value is outside [0, 255]
	// (0 means keep the kernel default).
	ErrTTLRange = errors.New("icmpengine: ttl out of range [0,255]")
	// ErrDontFragmentUnsupported is returned by Start when WithDontFragment was
	// set on a platform where the engine cannot set it on non-privileged sockets
	// (everything except Linux).
	ErrDontFragmentUnsupported = errors.New("icmpengine: dont fragment is only supported on linux")
	// ErrFamilyUnavailable is returned by Ping when the destination's address
	// family (IPv4 or IPv6) was disabled with WithIPv4/WithIPv6, or its socket
	// could not be opened at Start (e.g. IPv6 disabled in a container).
	ErrFamilyUnavailable = errors.New("icmpengine: address family unavailable")
	// ErrNoFamilies is returned by New when both IPv4 and IPv6 are disabled.
	ErrNoFamilies = errors.New("icmpengine: both IPv4 and IPv6 are disabled")
)

// maxSequence is the largest ICMP sequence number (16 bits).
const maxSequence = 1<<16 - 1

// maxDSCP is the largest 6-bit DSCP value.
const maxDSCP = 63

// maxPayloadSize caps the ICMP echo payload (data bytes after the 8-byte ICMP
// header). It sits just below the IPv4 ICMP data ceiling (65535 - 20 IP header
// - 8 ICMP header = 65507); real paths fragment long before this.
const maxPayloadSize = 65500

// DefaultPayloadSize is the number of ICMP data bytes a Ping sends unless
// PayloadSize says otherwise: 56, as ping does, which leaves room for the
// nonce that replies are checked against.
const DefaultPayloadSize = 56

// maxTTL is the largest IPv4 TTL / IPv6 hop limit (both are 8-bit fields).
const maxTTL = 255

// defaultTTL matches the Linux ping / kernel default outgoing TTL.
const defaultTTL = 64

// Internal defaults, previously exported *Cst constants.
const (
	defaultReceivers4 = 2
	defaultReceivers6 = 2
	// defaultReceiveBatch and maxReceiveBatch bound WithReceiveBatch.
	defaultReceiveBatch = 32
	maxReceiveBatch     = 1024

	// defaultSockets and maxSockets bound WithSockets.
	defaultSockets   = 1
	maxSockets       = 64
	receiveBufferMax = 200
)

type sequence uint16

// protocol is the internal IP-version selector: 4 for IPv4, 6 for IPv6.
type protocol uint8

const (
	proto4 protocol = 4
	proto6 protocol = 6
)

// config holds the values assembled from the Option functions passed to New.
type config struct {
	logger       *slog.Logger
	timeout      time.Duration
	readDeadline time.Duration
	receivers4   int
	receivers6   int
	nSockets     int
	rxBatch      int
	backend      Backend
	dscp         int
	ttl          int
	source       netip.Addr
	// The flags sit together so they pack into one word.
	splay        bool
	fakeSuccess  bool
	dontFragment bool
	ipv4         bool
	ipv6         bool
	kernelTS     bool
}

// Option configures an Engine created by New.
type Option func(*config)

// WithLogger sets the structured logger. A nil logger (the default) discards
// all log output.
func WithLogger(l *slog.Logger) Option { return func(c *config) { c.logger = l } }

// WithTimeout sets how long to wait for an echo reply before a ping is counted
// as a failure. Defaults to 1s.
func WithTimeout(d time.Duration) Option { return func(c *config) { c.timeout = d } }

// WithReadDeadline sets the receiver socket read deadline. It bounds how quickly
// receivers notice Close/cancellation; it is not a per-ping timeout. Defaults to 1s.
func WithReadDeadline(d time.Duration) Option { return func(c *config) { c.readDeadline = d } }

// WithReceivers sets the number of receiver goroutines per socket of each
// protocol; there is one socket per protocol unless WithSockets sets more.
// Defaults to 2 and 2.
func WithReceivers(v4, v6 int) Option {
	return func(c *config) { c.receivers4, c.receivers6 = v4, v6 }
}

// WithSockets sets how many ICMP sockets the engine opens per address family,
// from 1 to 64, each with its own receivers (WithReceivers). Writes to one
// socket take turns, which limits an engine with one socket to roughly 200,000
// echo requests a second; writes to different sockets run in parallel. Each
// target address always uses the same socket, so its requests keep one ICMP
// identifier, and more sockets do not speed up pings to a single address.
// Defaults to 1.
func WithSockets(n int) Option { return func(c *config) { c.nSockets = n } }

// WithReceiveBatch sets how many replies a receiver reads per system call
// (recvmmsg), from 1 to 1024. Replies are then matched to their requests in
// batches, taking the engine's lock once per batch. With kernel timestamps
// (WithKernelTimestamps) the RTTs are unaffected by the batching. 1 reads one
// reply per call. Linux only; elsewhere replies are read one at a time.
// Defaults to 32.
func WithReceiveBatch(n int) Option { return func(c *config) { c.rxBatch = n } }

// WithSplayReceivers staggers receiver startup over the read deadline instead of
// starting them all at once. Defaults to false.
func WithSplayReceivers(b bool) Option { return func(c *config) { c.splay = b } }

// WithFakeSuccess makes the engine synthesize successful replies without opening
// sockets or sending packets. Intended for testing only.
func WithFakeSuccess(b bool) Option { return func(c *config) { c.fakeSuccess = b } }

// WithExpiryBackend selects the data structure used to track outstanding pings.
// Defaults to BackendDaryHeap (the fastest in benchmarks); see docs/backends.md.
func WithExpiryBackend(b Backend) Option { return func(c *config) { c.backend = b } }

// WithDSCP marks every echo request sent by this engine with the given 6-bit
// DiffServ code point (0-63). It is written into the IPv4 ToS / IPv6 Traffic
// Class byte as v<<2 (the low two ECN bits stay zero) and applied once, at Start,
// to both the IPv4 and IPv6 socket. It is engine-wide rather than per-ping
// because the engine shares one socket per family across all concurrent pings.
// Defaults to 0 (unmarked). Values outside [0, 63] are rejected by New.
func WithDSCP(v int) Option { return func(c *config) { c.dscp = v } }

// WithTTL sets the outgoing IPv4 TTL (and the equivalent IPv6 hop limit) for
// every echo request sent by this engine. It is applied once, at Start, to both
// sockets — engine-wide rather than per-ping for the same reason as WithDSCP.
// Defaults to 64 (the Linux ping / kernel default); a value of 0 keeps the
// kernel default without setting the option. Values outside [0, 255] are
// rejected by New.
func WithTTL(n int) Option { return func(c *config) { c.ttl = n } }

// WithSource binds the engine's sockets to a specific source address, so echo
// requests leave from that address (useful on multi-homed hosts). The address
// applies to its own family only: an IPv4 source binds the IPv4 socket and
// leaves the IPv6 socket on its default (and vice versa). A zero Addr (the
// default) binds to the wildcard address. Binding is done at Start; an address
// that is not a local address makes Start fail.
func WithSource(addr netip.Addr) Option { return func(c *config) { c.source = addr } }

// WithDontFragment sets the IPv4 Don't-Fragment bit (and the IPv6 equivalent) on
// outgoing echo requests with a socket option
// (IP_MTU_DISCOVER / IPV6_MTU_DISCOVER = PROBE). Combined with WithPayloadSize
// it lets a caller probe the path MTU without privileged raw sockets: a probe
// too big for the path fails with a PacketTooBig ICMPError from the router
// that dropped it, and a probe too big for the outgoing interface fails at
// once with a LocalError (EMSGSIZE); both carry the MTU, and the smallest is
// reported as Result.PathMTU. The kernel's cached path MTU is ignored, so
// every probe tests the path as it is now. It is applied at Start; on
// platforms other than Linux, Start returns ErrDontFragmentUnsupported.
// Defaults to false.
func WithDontFragment(b bool) Option { return func(c *config) { c.dontFragment = b } }

// WithKernelTimestamps sets whether a reply's receive time is the kernel's
// (SO_TIMESTAMPNS): when the network stack took the packet, before it waited
// in the socket's queue for a receiver. RTTs then leave out the engine's own
// delay in reading replies, and a reply that arrived before its timeout counts
// as a success however late it was read, provided the timeout has not been
// reported yet (see LateReplies, ReadDelays). Without it, or where the kernel
// gives no stamp, a reply's time is when it was read. Linux only; elsewhere
// it has no effect. Defaults to true.
func WithKernelTimestamps(b bool) Option { return func(c *config) { c.kernelTS = b } }

// WithIPv4 enables or disables the IPv4 socket and its receivers. Defaults to
// true. With both families enabled, Start succeeds as long as at least one
// socket opens; Ping to a family that is disabled or failed to open returns
// ErrFamilyUnavailable.
func WithIPv4(b bool) Option { return func(c *config) { c.ipv4 = b } }

// WithIPv6 enables or disables the IPv6 socket and its receivers. Defaults to
// true. Disable it on hosts without IPv6 to skip the attempt entirely; see
// WithIPv4 for how a failure to open is handled.
func WithIPv6(b bool) Option { return func(c *config) { c.ipv6 = b } }

// Engine sends ICMP echo requests and matches them to replies. Create one with
// New, Start it, call Ping/PingAll, then Close it. An Engine is safe for
// concurrent use by multiple goroutines. It implements io.Closer.
type Engine struct {
	logger       *slog.Logger
	timeout      time.Duration
	readDeadline time.Duration
	protocols    []protocol       // enabled families, in open order
	receivers    map[protocol]int // per socket
	nSockets     int              // per family
	rxBatch      int
	dscp         int
	ttl          int
	source       netip.Addr
	pid          int

	// responder, when non-nil, makes the fake-success path deliver a simulated
	// RTT (or a drop/timeout) instead of an instant success. It is a test-only
	// hook installed via export_test.go before Start, so it needs no locking.
	responder func(addr netip.Addr, index int) (time.Duration, bool)

	// seqNext is the next ICMP sequence number to hand out; see reserveSeqBlock.
	// The flags follow it so that all of them pack into one word.
	seqNext      atomic.Uint32
	splay        bool
	fakeSuccess  bool
	dontFragment bool
	kernelTS     bool

	startOnce sync.Once
	closeOnce sync.Once
	closeErr  error

	// ctx/cancel are set by Start and drive shutdown of all goroutines.
	ctx    context.Context
	cancel context.CancelFunc

	// expiryTimer is the expirer's sleep timer. At most one expirer runs at a
	// time (expirerRun), and one that stops has finished with the timer before
	// it clears the flag, so the next one can reuse it.
	expiryTimer sleepTimer
	// wake tells a sleeping expirer that a request was pushed that expires
	// before sleepUntil. It holds one signal, and a push never blocks on it.
	wake chan struct{}

	// mu guards every field below. A single mutex is intentional: sharding
	// per-address state is possible (and the -pprof mutex profile would show
	// if it is ever needed) but the global "soonest expiry" invariant does not
	// shard cleanly, so it is deliberately left as future work.
	mu          sync.Mutex
	started     bool
	socketsOpen bool
	expirerRun  bool
	// sleepUntil is the expiry the expirer last went to sleep for.
	sleepUntil time.Time
	// sockets holds each open family's sockets, nSockets of them; a target
	// uses the one socketIndex picks.
	sockets map[protocol][]*icmp.PacketConn
	queue   expiryTracker
	// nonces makes the nonce of each echo request. ChaCha8 is
	// cryptographically strong; the seed comes from crypto/rand in New.
	nonces *mrand.ChaCha8
	// active counts the Pings in flight per address. The tracker forgets an
	// address when its last Ping ends.
	active map[netip.Addr]int
	// available holds the families usable by Ping: those whose socket opened
	// at Start (or every enabled family in fake-success mode).
	available map[protocol]bool

	receiversWG sync.WaitGroup
	expirerWG   sync.WaitGroup
	pingersWG   sync.WaitGroup

	errMu sync.Mutex
	bgErr error // first fatal background (receiver) error

	// rejected counts replies and ICMP errors that named an outstanding echo
	// request but did not match it; see RejectedReplies.
	rejected atomic.Uint64

	// late counts replies that matched their request but arrived after its
	// timeout; see LateReplies.
	late atomic.Uint64

	// readDelays holds one histogram per receiver, indexed [family][receiver]
	// (family 0 for IPv4), the receivers of socket 0 first; see ReadDelays.
	readDelays [2][]readDelayHist
	// writeDelays is the same for write delays; see WriteDelays.
	writeDelays [2][]readDelayHist
}

var _ io.Closer = (*Engine)(nil)

// New creates an Engine from the given options. It validates configuration and
// returns an error instead of terminating the process. New does not open
// sockets or start goroutines; call Start for that.
func New(opts ...Option) (*Engine, error) {
	c := config{
		timeout:      time.Second,
		readDeadline: time.Second,
		receivers4:   defaultReceivers4,
		receivers6:   defaultReceivers6,
		nSockets:     defaultSockets,
		rxBatch:      defaultReceiveBatch,
		backend:      BackendDaryHeap, // fastest across the benchmarks; see docs/backends.md
		ttl:          defaultTTL,      // matches the Linux ping / kernel default
		ipv4:         true,
		ipv6:         true,
		kernelTS:     true,
	}
	for _, o := range opts {
		o(&c)
	}

	if c.timeout <= 0 {
		return nil, fmt.Errorf("icmpengine: timeout must be > 0, got %s", c.timeout)
	}
	if c.readDeadline <= 0 {
		return nil, fmt.Errorf("icmpengine: read deadline must be > 0, got %s", c.readDeadline)
	}
	if c.receivers4 < 0 || c.receivers6 < 0 {
		return nil, fmt.Errorf("icmpengine: receiver counts must be >= 0, got v4=%d v6=%d", c.receivers4, c.receivers6)
	}
	if !c.fakeSuccess && c.receivers4+c.receivers6 < 1 {
		return nil, errors.New("icmpengine: at least one receiver is required")
	}
	if c.nSockets < 1 || c.nSockets > maxSockets {
		return nil, fmt.Errorf("icmpengine: sockets per family must be in [1,%d], got %d", maxSockets, c.nSockets)
	}
	if c.rxBatch < 1 || c.rxBatch > maxReceiveBatch {
		return nil, fmt.Errorf("icmpengine: receive batch must be in [1,%d], got %d", maxReceiveBatch, c.rxBatch)
	}
	if c.dscp < 0 || c.dscp > maxDSCP {
		return nil, ErrDSCPRange
	}
	if c.ttl < 0 || c.ttl > maxTTL {
		return nil, ErrTTLRange
	}
	if !c.ipv4 && !c.ipv6 {
		return nil, ErrNoFamilies
	}
	var protocols []protocol
	if c.ipv4 {
		protocols = append(protocols, proto4)
	}
	if c.ipv6 {
		protocols = append(protocols, proto6)
	}

	// The nonces, and the first sequence number, must not be guessable from
	// outside: a reply is matched on them.
	var seed [32]byte
	if _, err := crand.Read(seed[:]); err != nil {
		return nil, fmt.Errorf("icmpengine: seeding the nonce generator: %w", err)
	}
	nonces := mrand.NewChaCha8(seed)

	e := &Engine{
		nonces: nonces,
		// Start replaces ctx with the engine's own; until then it only has to
		// be usable.
		ctx:          context.Background(),
		logger:       loggerOrDiscard(c.logger),
		timeout:      c.timeout,
		readDeadline: c.readDeadline,
		protocols:    protocols,
		receivers:    map[protocol]int{proto4: c.receivers4, proto6: c.receivers6},
		nSockets:     c.nSockets,
		rxBatch:      c.rxBatch,
		splay:        c.splay,
		fakeSuccess:  c.fakeSuccess,
		dscp:         c.dscp,
		ttl:          c.ttl,
		source:       c.source.Unmap(),
		dontFragment: c.dontFragment,
		kernelTS:     c.kernelTS,
		readDelays:   [2][]readDelayHist{make([]readDelayHist, c.receivers4*c.nSockets), make([]readDelayHist, c.receivers6*c.nSockets)},
		writeDelays:  [2][]readDelayHist{make([]readDelayHist, c.receivers4*c.nSockets), make([]readDelayHist, c.receivers6*c.nSockets)},
		pid:          os.Getpid() & 0xffff,
		sockets:      make(map[protocol][]*icmp.PacketConn),
		queue:        newExpiryTracker(c.backend),
		wake:         make(chan struct{}, 1),
		active:       make(map[netip.Addr]int),
		available:    make(map[protocol]bool),
	}
	e.seqNext.Store(uint32(nonces.Uint64())) //nolint:gosec // any 32 bits will do
	return e, nil
}

// loggerOrDiscard returns l, or a logger that discards everything if l is nil.
func loggerOrDiscard(l *slog.Logger) *slog.Logger {
	if l != nil {
		return l
	}
	return slog.New(slog.DiscardHandler)
}

// Start opens the ICMP sockets and launches the receiver goroutines. The
// provided context governs the engine's lifetime: canceling it (or calling
// Close) shuts everything down. Start may be called only once.
func (e *Engine) Start(ctx context.Context) error {
	err := ErrAlreadyStarted
	e.startOnce.Do(func() {
		e.ctx, e.cancel = context.WithCancel(ctx)

		if e.fakeSuccess {
			// No sockets or receivers: the expirer synthesizes successes.
			e.mu.Lock()
			for _, p := range e.protocols {
				e.available[p] = true
			}
			e.started = true
			e.mu.Unlock()
			e.logger.Debug("engine started in fake-success mode")
			err = nil
			return
		}

		if oerr := e.openSockets(); oerr != nil {
			err = oerr
			return
		}
		e.startReceivers()

		e.mu.Lock()
		e.started = true
		e.mu.Unlock()
		e.logger.Debug("engine started")
		err = nil
	})
	return err
}

// startReceivers launches each socket's receiver goroutines, optionally
// splaying a family's start times across the read deadline.
func (e *Engine) startReceivers() {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, p := range e.protocols {
		sockets := e.sockets[p] // none if disabled or failed to open
		perSocket := e.receivers[p]
		total := perSocket * len(sockets)
		for r := range total {
			e.receiversWG.Add(1)
			go e.receiver(p, r, newReceiverSocket(p, sockets[r/perSocket], e.rxBatch))
			if e.splay {
				splay := time.Duration(float64(e.readDeadline) / float64(total))
				select {
				case <-time.After(splay):
				case <-e.ctx.Done():
					return
				}
			}
		}
	}
}

// Close shuts the engine down: it cancels the engine context, waits for all
// in-flight pings and background goroutines to finish, and closes the sockets.
// Close is idempotent and returns the first fatal background error, if any.
func (e *Engine) Close() error {
	e.closeOnce.Do(func() {
		if e.cancel == nil {
			// Start was never called.
			return
		}
		// Cancel, then unblock any receiver parked in a read so shutdown is
		// prompt rather than waiting up to a full (backed-off) read deadline.
		// In this order: see receiver.
		e.cancel()

		e.mu.Lock()
		for _, socks := range e.sockets {
			for _, s := range socks {
				_ = s.SetReadDeadline(time.Now())
			}
		}
		e.mu.Unlock()

		e.pingersWG.Wait()
		e.expirerWG.Wait()
		e.receiversWG.Wait()

		if cerr := e.closeSockets(); cerr != nil {
			e.logger.Warn("closing sockets", "err", cerr)
		}

		e.mu.Lock()
		e.started = false
		e.mu.Unlock()

		e.closeErr = e.Err()
		e.logger.Debug("engine closed")
	})
	return e.closeErr
}

// Err returns the first fatal error observed by a background (receiver)
// goroutine, or nil. A non-nil Err means the engine has begun shutting itself
// down.
func (e *Engine) Err() error {
	e.errMu.Lock()
	defer e.errMu.Unlock()
	return e.bgErr
}

// setErr records the first fatal background error.
func (e *Engine) setErr(err error) {
	e.errMu.Lock()
	if e.bgErr == nil {
		e.bgErr = err
	}
	e.errMu.Unlock()
}

// debugOn reports whether debug logging is enabled. The per-packet paths ask
// before they log: building a log call's arguments allocates even when the
// handler then discards the record.
func (e *Engine) debugOn() bool {
	return e.logger.Enabled(e.ctx, slog.LevelDebug)
}

// isStarted reports whether the engine is currently started.
func (e *Engine) isStarted() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.started
}

// protocolFor returns the internal protocol selector for addr.
func protocolFor(addr netip.Addr) (protocol, bool) {
	switch {
	case addr.Is4():
		return proto4, true
	case addr.Is6():
		return proto6, true
	default:
		return 0, false
	}
}

// enabled reports whether protocol p was enabled at New (WithIPv4/WithIPv6).
func (e *Engine) enabled(p protocol) bool { return slices.Contains(e.protocols, p) }

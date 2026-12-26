package icmpengine

import (
	"context"
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"sync"
	"syscall"
	"time"

	"golang.org/x/net/icmp"
)

// Result holds the aggregated statistics for a single Ping call.
type Result struct {
	IP         netip.Addr
	Successes  int
	Failures   int
	OutOfOrder int
	// RTTs holds the round-trip time of every successful reply, in arrival
	// order (or ascending with SortRTTs). Lost packets are not included, so
	// len(RTTs) == Successes.
	RTTs  []time.Duration
	Count int
	Min   time.Duration
	Max   time.Duration
	Mean  time.Duration
	// StdDev is the population standard deviation of RTTs (like ping's mdev).
	StdDev time.Duration
	// Variance is the population variance of RTTs in seconds², stored scaled
	// by time.Second (so a variance of 0.0067s² reads as 6.7ms). It underflows
	// to 0 when StdDev is below ~32µs.
	//
	// Deprecated: use StdDev, which has meaningful units.
	Variance time.Duration
	Sum      time.Duration
	// HopLimits holds the IPv4 TTL / IPv6 hop limit of each reply, aligned
	// with RTTs (before SortRTTs reorders RTTs); -1 where unknown (non-Linux,
	// or fake-success mode). The sender's initial TTL minus this value is the
	// number of hops on the return path.
	HopLimits []int
	// ICMPErrors lists the packets that failed because of an ICMP error
	// (unreachable, time exceeded, packet too big, ...) or a local send error
	// rather than a timeout. They are included in Failures. ICMP errors are
	// reported on Linux only; elsewhere those packets time out.
	ICMPErrors []ICMPError
	// PathMTU is the smallest MTU reported by a PacketTooBig or local EMSGSIZE
	// error during this Ping, or 0 if none was reported.
	PathMTU int
	// Duration is the wall-clock time the Ping call took.
	Duration time.Duration
}

// pingSink is where one Ping takes the results of its packets. Each pending
// entry points at the sink of the Ping that sent it, so that several Pings to
// one address can be in flight at once.
type pingSink struct{ results chan pingResult }

// pingSinkSize is how many results can be in a sink unread. A send to it never
// blocks: a Ping sends a packet only after it took the result of the one
// before, and a packet resolves at most once, so there is one of those, and
// one resultCanceled each from the caller's context and the engine's.
const pingSinkSize = 3

func newPingSink() pingSink { return pingSink{results: make(chan pingResult, pingSinkSize)} }

// cancel tells the Ping that a context was canceled.
func (s *pingSink) cancel() { s.results <- pingResult{outcome: resultCanceled} }

// pingOutcome is what a pingResult says.
type pingOutcome uint8

const (
	resultSuccess  pingOutcome = iota // answered in time
	resultFailed                      // timed out, or an ICMP error; see pending.icmpErr
	resultCanceled                    // no packet's: the caller or the engine gave up
)

// pingResult is passed to a Ping when a packet resolves, by a receiver, the
// expirer or a fake success, and when the Ping is canceled. It has no pointers,
// so that the channel is one allocation and a send needs no write barrier.
type pingResult struct {
	Pkt      int // index of the packet within the Ping
	RTT      time.Duration
	HopLimit int // -1 if unknown
	outcome  pingOutcome
}

// pingConfig holds the per-call options assembled from PingOption values.
type pingConfig struct {
	sortRTTs    bool
	dropProb    float64
	timeout     time.Duration // 0 = use the engine default
	payloadSize int           // ICMP data bytes after the 8-byte header
}

// PingOption customizes a single Ping call.
type PingOption func(*pingConfig)

// SortRTTs sorts Result.RTTs ascending before returning.
func SortRTTs() PingOption { return func(c *pingConfig) { c.sortRTTs = true } }

// DropProbability fakes packet loss with the given probability in [0,1] by not
// actually sending the echo request. Intended for testing only.
func DropProbability(p float64) PingOption { return func(c *pingConfig) { c.dropProb = p } }

// PingTimeout overrides the engine's default timeout for this Ping call, so
// different destinations can wait different amounts of time before a packet is
// counted as a failure (e.g. 10ms on a LAN, hours for an interplanetary link).
// A zero value keeps the engine default; a negative value is rejected.
func PingTimeout(d time.Duration) PingOption { return func(c *pingConfig) { c.timeout = d } }

// PayloadSize sets the number of ICMP data bytes appended after the 8-byte ICMP
// header, like ping's -s option (so PayloadSize(56) yields a 64-byte ICMP
// message). The kernel adds the IP header on top. The default is
// DefaultPayloadSize. A payload under 8 bytes has no room for the nonce that
// replies are checked against, so use one only where forged replies are not a
// concern; 0 sends a bare echo request. Values outside [0, 65500] are rejected
// by Ping.
func PayloadSize(n int) PingOption { return func(c *pingConfig) { c.payloadSize = n } }

// Target describes one destination for PingAll.
type Target struct {
	Addr     netip.Addr
	Count    int
	Interval time.Duration
	Options  []PingOption
}

// Ping sends count echo requests to addr, interval apart, and returns aggregated
// statistics. It blocks until every packet has been answered or timed out, or
// until ctx (or the engine) is canceled. On cancellation it returns the partial
// Result gathered so far alongside a non-nil error.
func (e *Engine) Ping(ctx context.Context, addr netip.Addr, count int, interval time.Duration, opts ...PingOption) (Result, error) {
	if !e.started.Load() {
		return Result{}, ErrNotStarted
	}
	if count < 0 || count > maxSequence {
		return Result{}, ErrCountRange
	}
	proto, ok := protocolFor(addr)
	if !ok {
		return Result{}, fmt.Errorf("%w: %s", ErrInvalidAddr, addr)
	}

	pc := pingConfig{payloadSize: DefaultPayloadSize}
	for _, o := range opts {
		o(&pc)
	}
	if pc.timeout < 0 {
		return Result{}, ErrTimeoutRange
	}
	if pc.payloadSize < 0 || pc.payloadSize > maxPayloadSize {
		return Result{}, ErrPayloadSizeRange
	}
	timeout := e.timeout
	if pc.timeout > 0 {
		timeout = pc.timeout
	}

	// Everything the packets share is built once, so that sending one
	// allocates nothing: the destination, the wire bytes (patched per sequence)
	// and the expiry-queue entry, which the packets use in turn.
	ps := pingSend{
		addr:    addr,
		proto:   proto,
		timeout: timeout,
		wire:    uint16(echoHeaderLen + pc.payloadSize), //nolint:gosec // payloadSize <= maxPayloadSize
		sink:    newPingSink(),
	}
	if err := e.registerPing(&ps); err != nil {
		return Result{}, err
	}
	defer e.finishPing(&ps)
	// A cancellation arrives like a result, so that the loop below waits on one
	// channel. A context that cannot be canceled needs no watching.
	if ctx.Done() != nil {
		defer context.AfterFunc(ctx, ps.sink.cancel)()
	}
	// AfterFunc does not create a context, so contextcheck's warning does not
	// apply here.
	defer context.AfterFunc(e.ctx, ps.sink.cancel)() //nolint:contextcheck
	ps.base = e.reserveSeqBlock(count)
	if !e.fakeSuccess {
		ps.dst = &net.UDPAddr{IP: net.IP(addr.AsSlice())}
		ps.pkt = newEchoPacket(e.pid, proto, pc.payloadSize)
	}
	var pace sleepTimer // one timer for all of this Ping's intervals
	defer pace.stop()
	result := Result{IP: addr, RTTs: make([]time.Duration, 0, count), HopLimits: make([]int, 0, count)}
	var st rttStats
	startTime := time.Now()
	canceled := false

	for i := range count {
		if ctx.Err() != nil || e.ctx.Err() != nil {
			canceled = true
			break
		}
		e.followSockets(&ps)
		loopStart := time.Now()
		ps.loopStart = loopStart
		drop := pc.dropProb > 0 && fakeDrop(pc.dropProb)

		status, sendErr, serr := e.sendPacket(&ps, i, drop)
		if serr != nil {
			return finishResult(result, st, pc, startTime), serr
		}
		switch status {
		case sendStopped:
			canceled = true
		case sendFailed:
			// The kernel rejected this packet (e.g. EMSGSIZE, EHOSTUNREACH):
			// it is lost, but the Ping carries on with the next one.
			recordFailure(&result, sendErr, i)
		case sendOK:
			// Wait for this packet to resolve (reply, timeout, or cancellation).
			switch r := <-ps.sink.results; r.outcome {
			case resultSuccess:
				recordSuccess(&result, &st, r.RTT, r.HopLimit, r.Pkt != i)
			case resultFailed:
				recordFailure(&result, ps.pending.icmpErr, r.Pkt)
			case resultCanceled:
				canceled = true
			}
		}
		if canceled {
			break
		}

		if wait := interval - time.Since(loopStart); i+1 < count && wait > 0 {
			select {
			case <-pace.start(wait):
			case <-ps.sink.results:
				// Packet i has resolved, so this is a cancellation: the next
				// round finds it.
			}
		}
	}

	result = finishResult(result, st, pc, startTime)
	if canceled {
		if e.ctx.Err() != nil {
			return result, fmt.Errorf("icmpengine: engine closed: %w", e.ctx.Err())
		}
		return result, context.Cause(ctx)
	}
	return result, nil
}

// registerPing checks that ps.addr can be pinged, finds its shard and socket,
// and counts the Ping as active. A Ping that registered must end with
// finishPing.
//
// The shard's lock makes the check of the context and the count one step for
// Close, which takes every shard's lock after canceling the context and before
// it waits for the Pings. While the context is live here, Close has therefore
// not cleared the sockets.
func (e *Engine) registerPing(ps *pingSend) error {
	ps.sockets = e.Sockets()
	i := socketIndex(ps.addr, ps.sockets)
	s := e.shards[i]
	s.mu.Lock()
	defer s.mu.Unlock()
	if e.ctx.Err() != nil {
		return ErrNotStarted
	}
	if !e.available[ps.proto] {
		return fmt.Errorf("%w: %s", ErrFamilyUnavailable, ps.addr)
	}
	s.active[ps.addr]++
	e.pingersWG.Add(1)
	ps.shard = s
	if socks := e.sockets[ps.proto]; len(socks) > 0 {
		ps.socket = socks[i]
	}
	return nil
}

// finishPing ends what registerPing began.
func (e *Engine) finishPing(ps *pingSend) {
	e.leaveShard(ps)
	e.pingersWG.Done()
}

// leaveShard removes what is left of a Ping from its shard: its packet, if one
// is still outstanding, and the address itself if no other Ping to it is in
// flight there.
func (e *Engine) leaveShard(ps *pingSend) {
	s := ps.shard
	s.mu.Lock()
	ps.countWait(s.waits.cur)        // that is recent enough, and saves a look at the clock
	s.queue.removeEntry(&ps.pending) // does nothing if it is not in there
	if s.active[ps.addr]--; s.active[ps.addr] <= 0 {
		delete(s.active, ps.addr)
		s.queue.deleteAddr(ps.addr)
	}
	s.mu.Unlock()
}

// reserveSeqBlock reserves count consecutive ICMP sequence numbers (wrapping at
// 65535) for one Ping and returns the first. Blocks are engine-wide, so a late
// reply to an earlier Ping to the same address carries a sequence number the
// current Ping never sent and is not mistaken for one of its replies.
func (e *Engine) reserveSeqBlock(count int) sequence {
	n := uint32(count) //nolint:gosec // count is validated to [0, maxSequence]
	return sequence(e.seqNext.Add(n) - n)
}

// seqRetries is how many other sequence numbers sendPacket tries when the one
// it would use is still outstanding for the same address. That takes 65,536
// sequence numbers handed out while one packet waits, so it is rare, and the
// next number is almost always free.
const seqRetries = 8

// pushFree pushes p to s, its shard. If another Ping has a packet with p's sequence number
// outstanding for the address, p gets another one: the tracker holds one entry
// per (addr, seq). It reports false, with p not pushed, if every try was
// taken. Callers hold s.mu.
func (e *Engine) pushFree(s *trackerShard, p *pending) bool {
	for range seqRetries {
		if s.queue.tryPush(p) {
			return true
		}
		p.seq = e.reserveSeqBlock(1)
	}
	return s.queue.tryPush(p)
}

// sendStatus is the outcome of sendPacket.
type sendStatus uint8

const (
	sendOK      sendStatus = iota // registered (and written, unless faked)
	sendStopped                   // engine shut down; nothing registered
	sendFailed                    // the kernel rejected this one packet
)

// writePacket and sendErrQueue, which gives the error queue of a socket after a
// failed send, are indirections so tests can inject send errors and what they
// leave behind.
var (
	writePacket  = writeTo
	sendErrQueue = func(p protocol, c *icmp.PacketConn) socketReader { return icmpSocket{p: p, c: c} }
)

// staleSendRetries is how many times a rejected echo request is written again
// before it counts as rejected. When an ICMP error arrives, the kernel also
// parks its errno in the socket (sk_err), and the next sendto on that socket
// fails with it, and clears it, without transmitting. The socket is shared by
// every concurrent Ping, so that send is usually for another address: the
// error belongs to an earlier probe, which still gets it from the error queue.
// A stale error does not repeat, so the retry goes out; a genuine rejection
// (EMSGSIZE above the path MTU, no local route) fails every attempt. More than
// one retry because draining one queued error re-arms sk_err with the next.
const staleSendRetries = 2

// writeWithRetry writes wb, retrying per-packet errors staleSendRetries times
// (see staleSendRetries). It returns the last error, and whether any attempt
// failed with a per-packet error: the caller must then drain the error queue,
// since the receiver only drains it when a read reports sk_err, and this send
// consumed that.
func writeWithRetry(socket *icmp.PacketConn, wb []byte, dst *net.UDPAddr) (sawPacketErr bool, err error) {
	err = writePacket(socket, wb, dst)
	for r := 0; r < staleSendRetries && err != nil && isPacketSendErr(err); r++ {
		sawPacketErr = true
		err = writePacket(socket, wb, dst)
	}
	return sawPacketErr || (err != nil && isPacketSendErr(err)), err
}

// isPacketSendErr reports whether a write error affects only this packet (the
// destination or path is the problem), as opposed to the socket itself.
func isPacketSendErr(err error) bool {
	for _, errno := range []syscall.Errno{
		syscall.EMSGSIZE,     // larger than the (path) MTU with DF set
		syscall.EHOSTUNREACH, // no route / ICMP unreachable cached
		syscall.ENETUNREACH,
		syscall.EHOSTDOWN,
		syscall.ENETDOWN,
		syscall.ECONNREFUSED, // pending ICMP error reported on this send
		syscall.ENOBUFS,      // transient: send buffer / qdisc full
	} {
		if errors.Is(err, errno) {
			return true
		}
	}
	return false
}

// pingSend is what one Ping's packets share, built once by Ping. It belongs to
// that Ping's goroutine.
type pingSend struct {
	addr    netip.Addr
	shard   *trackerShard    // of addr
	socket  *icmp.PacketConn // of addr; nil in fake-success mode, which sends nothing
	dst     *net.UDPAddr     // nil in fake-success mode
	pkt     echoPacket       // unset in fake-success mode
	sink    pingSink         // where this Ping's results arrive
	timeout time.Duration    // per packet
	wire    uint16           // length of each echo request: header and payload
	base    sequence         // wire sequence of packet 0, unless that one was taken
	proto   protocol
	sockets int // the number of sockets that shard and socket were chosen for

	// loopStart is when the present packet's turn began, and sendWait how long
	// packets waited from there to the end of their write, as far as the shard
	// has not been told; see countWait.
	loopStart time.Time
	sendWait  time.Duration

	// pending is the expiry-queue entry of the packet that was sent last. One is
	// enough: a Ping sends a packet only after the one before has resolved. So
	// whoever finds the entry through the tracker may use it until it sends the
	// packet's result, but a pointer to it kept from an earlier look says nothing:
	// the entry may be another packet's by now, even in another shard.
	pending pending
}

// countWait tells the Ping's shard how long the Ping's packets have waited to be
// sent since the last time. It waits for a moment when the shard's lock is held
// anyway, the turn of the Ping's next packet. So a wait counts in slot, that of the
// time of that turn. Pings whose packets come in a bunch have their next turns in
// one too, so that tells bunches from a queue as well as the time of the wait
// itself.
func (ps *pingSend) countWait(slot *waitSlot) {
	slot.send += ps.sendWait
	ps.sendWait = 0
}

// sendPacket registers echo request i (wire sequence base+i) in the expiry
// queue (expiring after the Ping's timeout) and writes it to the wire, unless
// faking success or a drop. It reports sendStopped if the engine has shut
// down, and sendFailed (with the pending entry removed, and a LocalError
// describing it) if the kernel rejected the packet for a per-packet reason;
// other write errors are returned.
func (e *Engine) sendPacket(ps *pingSend, i int, drop bool) (sendStatus, *ICMPError, error) {
	s, addr, timeout := ps.shard, ps.addr, ps.timeout
	seq := ps.base + sequence(i) //nolint:gosec // i < count <= maxSequence; wrap is intended

	// Test-only simulation: when a responder is installed, the fake-success path
	// delivers a simulated RTT after a timer rather than an instant success. A
	// simulated reply that arrives within the timeout is a success; anything
	// else (no response, or an RTT past the timeout) falls through to a timeout.
	simulateSuccess, simRTT := false, time.Duration(0)
	if e.fakeSuccess && e.responder != nil {
		rtt, respond := e.responder(addr, i)
		drop = true // the expirer only ever times these out; success comes via timer
		simulateSuccess = respond && rtt < timeout
		simRTT = rtt
	}

	s.mu.Lock()
	if e.ctx.Err() != nil {
		s.mu.Unlock()
		return sendStopped, nil, nil
	}
	send := time.Now()
	ps.countWait(s.waits.at(send))
	s.packets++
	// The packet before has resolved, so nobody else has the entry.
	p := &ps.pending
	*p = pending{addr: addr, seq: seq, send: send, expiry: send.Add(timeout), fakeDrop: drop, sink: &ps.sink, pkt: i, wire: ps.wire}
	// Also when faking, where no packet carries it: the tests reply with it.
	if int(ps.wire) >= echoHeaderLen+nonceLen {
		p.nonce, p.hasNonce = s.nonces.Uint64(), true
	}
	if !e.pushFree(s, p) {
		s.mu.Unlock()
		return sendFailed, &ICMPError{Kind: LocalError, Errno: syscall.EADDRINUSE}, nil
	}
	e.ensureExpirer(s, p.expiry)
	s.mu.Unlock()

	if simulateSuccess {
		e.scheduleFakeSuccess(s, p, simRTT)
	}

	if !e.fakeSuccess && !drop {
		sawPacketErr, werr := writeWithRetry(ps.socket, ps.pkt.wire(p.seq, p.nonce), ps.dst)
		written := time.Now()
		waited := written.Sub(ps.loopStart)
		ps.sendWait += waited
		if waited > slowSend {
			e.slow.tell()
		}
		if werr == nil {
			// The RTT counts from here: the time since send is spent
			// waiting to write (the socket, the scheduler), not on the wire.
			p.wrote.Store(written.UnixNano())
		}
		if werr == nil && sawPacketErr && ps.socket != nil {
			// The error was another probe's: deliver what it left queued.
			e.drainErrQueue(s, sendErrQueue(ps.proto, ps.socket))
		}
		if werr != nil {
			s.mu.Lock()
			owned := s.queue.removeEntry(p)
			s.mu.Unlock()
			if !owned {
				// Already resolved (an ICMP error about it, or its timeout):
				// the Ping takes that result.
				return sendOK, nil, nil
			}
			if isPacketSendErr(werr) {
				if e.debugOn() {
					e.logger.Debug("echo request rejected by kernel", "addr", addr, "seq", p.seq, "err", werr)
				}
				return sendFailed, e.localSendError(ps, werr), nil
			}
			return sendStopped, nil, werr
		}
	}
	return sendOK, nil, nil
}

// localSendError describes a packet the kernel refused to send. It drains the
// error queue: for EMSGSIZE the kernel left the MTU the packet exceeded there, and any
// ICMP errors for other probes are dispatched as usual (the failed send
// consumed the sk_err that would have made the receiver drain them).
func (e *Engine) localSendError(ps *pingSend, werr error) *ICMPError {
	ie := &ICMPError{Kind: LocalError}
	if errno, ok := errors.AsType[syscall.Errno](werr); ok {
		ie.Errno = errno
	}
	if ps.socket == nil {
		return ie
	}
	events, err := sendErrQueue(ps.proto, ps.socket).readErrQueue()
	if err != nil {
		e.logger.Debug("reading icmp error queue after a rejected send", "err", err)
	}
	for _, ev := range events {
		if !ev.hasSeq && ev.err.Kind == LocalError && ev.dst == ps.addr && ev.err.MTU > 0 {
			ie.MTU = ev.err.MTU
			continue
		}
		e.handleICMPError(ps.shard, ev)
	}
	return ie
}

// scheduleFakeSuccess (test-only, responder path) delivers a simulated success
// for p, just sent, after rtt of fake time, removing it so the expirer will not
// also time it out. If that packet has resolved by then, nothing is delivered.
func (e *Engine) scheduleFakeSuccess(s *trackerShard, p *pending, rtt time.Duration) {
	addr, seq, pkt := p.addr, p.seq, p.pkt
	time.AfterFunc(rtt, func() {
		s.mu.Lock()
		// The entry may be a later packet's by now. Only one that is found in
		// this shard is safe to look at.
		q, ok := s.queue.get(addr, seq)
		if !ok || q != p || p.pkt != pkt {
			s.mu.Unlock()
			return
		}
		s.queue.removeEntry(p)
		s.mu.Unlock()
		p.sink.results <- pingResult{Pkt: pkt, RTT: rtt, HopLimit: -1}
	})
}

// finishResult fills in the derived fields (duration, count, mean, spread,
// sorted RTTs).
func finishResult(result Result, st rttStats, pc pingConfig, startTime time.Time) Result {
	result.Duration = time.Since(startTime)
	result.Count = result.Successes + result.Failures
	if st.n > 0 {
		v := st.m2 / float64(st.n) // population variance, ns²
		result.Mean = time.Duration(math.Round(st.mean))
		result.StdDev = time.Duration(math.Round(math.Sqrt(v)))
		// ns² -> s² is /1e18; scaled by time.Second (1e9 ns) leaves /1e9.
		result.Variance = time.Duration(math.Round(v / float64(time.Second)))
	}
	if pc.sortRTTs {
		slices.Sort(result.RTTs)
	}
	return result
}

// sleepTimer is a timer made on its first wait and reset for each one after,
// so that a loop of waits (a Ping's intervals, the expirer) allocates one
// timer instead of one per wait. It belongs to one goroutine at a time. The zero value is ready to use.
type sleepTimer struct{ t *time.Timer }

// sleepResult is why a sleep ended.
type sleepResult uint8

const (
	sleepDone     sleepResult = iota // the time passed
	sleepCanceled                    // the context was canceled first
	sleepWoken                       // the wake channel was signaled first
)

// start sets the timer to d and returns its channel. The wait before must be
// over: the timer fired and was received from, or it was stopped.
func (it *sleepTimer) start(d time.Duration) <-chan time.Time {
	if it.t == nil {
		it.t = time.NewTimer(d)
	} else {
		it.t.Reset(d) // since Go 1.23 this also empties the channel
	}
	return it.t.C
}

// sleepOrWake waits for d (if positive), or until ctx is done or wake is
// signaled. A nil wake never is.
func (it *sleepTimer) sleepOrWake(ctx context.Context, d time.Duration, wake <-chan struct{}) sleepResult {
	if d <= 0 {
		return sleepDone
	}
	select {
	case <-it.start(d):
		return sleepDone
	case <-ctx.Done():
		it.t.Stop()
		return sleepCanceled
	case <-wake:
		it.t.Stop()
		return sleepWoken
	}
}

// stop releases the timer, if one was made.
func (it *sleepTimer) stop() {
	if it.t != nil {
		it.t.Stop()
	}
}

// rttStats accumulates the running mean and sum of squared deviations (M2) of
// the RTTs in float64 nanoseconds, using Welford's one-pass algorithm.
type rttStats struct {
	n    int
	mean float64 // ns
	m2   float64 // ns²
}

// recordSuccess folds one reply's RTT into the result and running statistics.
func recordSuccess(result *Result, st *rttStats, rtt time.Duration, hopLimit int, outOfOrder bool) {
	result.RTTs = append(result.RTTs, rtt)
	result.HopLimits = append(result.HopLimits, hopLimit)
	result.Sum += rtt
	if result.Successes == 0 {
		result.Min = rtt
		result.Max = rtt
	} else {
		result.Min = min(result.Min, rtt)
		result.Max = max(result.Max, rtt)
	}
	result.Successes++
	if outOfOrder {
		result.OutOfOrder++
	}

	st.n++
	x := float64(rtt)
	d := x - st.mean
	st.mean += d / float64(st.n)
	st.m2 += d * (x - st.mean)
}

// recordFailure counts one lost packet: a timeout when ie is nil, otherwise an
// ICMP or local error for packet index idx (which also updates PathMTU).
func recordFailure(result *Result, ie *ICMPError, idx int) {
	result.Failures++
	if ie == nil {
		return
	}
	rec := *ie
	rec.Seq = idx
	result.ICMPErrors = append(result.ICMPErrors, rec)
	if rec.MTU > 0 && (result.PathMTU == 0 || rec.MTU < result.PathMTU) {
		result.PathMTU = rec.MTU
	}
}

// PingAll pings every target concurrently with at most concurrency pings in
// flight at once (concurrency <= 0 means one worker per target). Results are
// returned aligned to targets. It returns the first error encountered, if any;
// per-target partial results are still populated.
func (e *Engine) PingAll(ctx context.Context, concurrency int, targets []Target) ([]Result, error) {
	results := make([]Result, len(targets))
	if len(targets) == 0 {
		return results, nil
	}
	if concurrency <= 0 || concurrency > len(targets) {
		concurrency = len(targets)
	}

	sem := make(chan struct{}, concurrency)
	var (
		wg       sync.WaitGroup
		errOnce  sync.Once
		firstErr error
	)
	for i := range targets {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int) {
			defer wg.Done()
			defer func() { <-sem }()
			t := targets[i]
			r, err := e.Ping(ctx, t.Addr, t.Count, t.Interval, t.Options...)
			results[i] = r
			if err != nil {
				errOnce.Do(func() { firstErr = err })
			}
		}(i)
	}
	wg.Wait()
	return results, firstErr
}

// fakeDrop reports true with probability dropProb in (0,1].
func fakeDrop(dropProb float64) bool {
	return dropProb > 0 && rand.Float64() >= (1-dropProb)
}

// writeTo sends wb to dst on socket, translating write failures into errors.
func writeTo(socket *icmp.PacketConn, wb []byte, dst *net.UDPAddr) error {
	n, err := socket.WriteTo(wb, dst)
	if err != nil {
		if errors.Is(err, syscall.ENOBUFS) {
			return fmt.Errorf("icmpengine: socket send buffer full (ENOBUFS): %w", err)
		}
		return fmt.Errorf("icmpengine: writing echo request to %s: %w", dst.IP, err)
	}
	if n != len(wb) {
		return fmt.Errorf("icmpengine: short write to %s: wrote %d of %d bytes", dst.IP, n, len(wb))
	}
	return nil
}

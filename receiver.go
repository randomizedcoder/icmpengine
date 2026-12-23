package icmpengine

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"
)

const (
	// Timeouts-in-a-row (tiar) thresholds and multipliers: the receiver backs
	// off its socket read deadline after repeated idle timeouts to reduce
	// syscall thrashing while still noticing shutdown reasonably quickly.
	tiarLow    = 5
	tiarMedium = 10
	tiarHigh   = 20

	multiLow    = 2
	multiMedium = 10
	multiHigh   = 20
)

// bufPool recycles receive buffers to reduce GC pressure.
var bufPool = sync.Pool{
	New: func() any {
		b := make([]byte, receiveBufferMax)
		return &b
	},
}

// timeoutsInARowCalculator returns the read-deadline multiplier for a number of
// consecutive timeouts, using the package tiar constants.
func timeoutsInARowCalculator(timeoutsInARow int) (multiplier float64) {
	return tiarCalculator(timeoutsInARow, tiarLow, tiarMedium, tiarHigh, multiLow, multiMedium, multiHigh)
}

// tiarCalculator returns the multiplier for a number of consecutive timeouts
// against the given thresholds. Separated out so it can be unit tested.
func tiarCalculator(tiar int, low int, medium int, high int, mLow float64, mMedium float64, mHigh float64) (multiplier float64) {
	multiplier = 1
	switch {
	case tiar >= high:
		multiplier = mHigh
	case tiar >= medium:
		multiplier = mMedium
	case tiar >= low:
		multiplier = mLow
	}
	return multiplier
}

// Read-error backoff: after a transient (non-timeout) read error the receiver
// sleeps readErrBackoffMin, doubling per consecutive error up to the read
// deadline, so a persistent error cannot busy-spin a core.
const readErrBackoffMin = time.Millisecond

// readErrLogEvery rate-limits transient read-error logging: the first error of
// a run is logged, then every readErrLogEvery-th.
const readErrLogEvery = 1000

// receiver reads ICMP echo replies from one socket, matches them to outstanding
// pings, and forwards the round-trip time to the waiting Ping call. It runs
// until the engine context is canceled. A blocking ReadFrom is bounded by a
// read deadline (backed off via the tiar table) so cancellation is observed.
//
// Only a closed socket is fatal. Other read errors (for example ICMP errors
// such as ECONNREFUSED or EHOSTUNREACH surfaced on the socket, or ENOBUFS) are
// transient: they are logged, backed off, and the receiver keeps going.
func (e *Engine) receiver(proto protocol, index int, socket socketReader) {
	defer e.receiversWG.Done()

	e.logger.Debug("receiver started", "proto", proto, "index", index)

	for timeoutsInARow, errsInARow := 0, 0; ; {
		select {
		case <-e.ctx.Done():
			return
		default:
		}

		buf := bufPool.Get().(*[]byte)

		readDeadline := time.Duration(float64(e.readDeadline) * timeoutsInARowCalculator(timeoutsInARow))
		_ = socket.SetReadDeadline(time.Now().Add(readDeadline))

		n, hopLimit, peer, err := socket.readMsg(*buf)
		receiveTime := time.Now()

		var netErr net.Error
		switch {
		case err == nil:
			timeoutsInARow, errsInARow = 0, 0
			if n > 0 {
				e.handleReply((*buf)[:n], hopLimit, peer, receiveTime, proto, index) // bce:ok n is the read's return value
			}
		case errors.As(err, &netErr) && netErr.Timeout():
			timeoutsInARow++
			errsInARow = 0
		case e.ctx.Err() != nil:
			// Expected: the socket was closed as part of shutdown.
			bufPool.Put(buf)
			return
		case errors.Is(err, net.ErrClosed):
			// The socket is gone while the engine is live: nothing more can be
			// received, so record it and shut the engine down.
			bufPool.Put(buf)
			e.setErr(fmt.Errorf("icmpengine: receiver proto=%d index=%d read: %w", proto, index, err))
			e.logger.Error("receiver socket closed, shutting engine down", "proto", proto, "index", index, "err", err)
			e.cancel()
			return
		default:
			// A pending ICMP error surfaces as a read error: drain and
			// dispatch the error queue. If that explained it, carry on at
			// full speed; otherwise back off.
			if e.drainErrQueue(socket) > 0 {
				errsInARow = 0
				break
			}
			errsInARow++
			if (errsInARow == 1 || errsInARow%readErrLogEvery == 0) && e.debugOn() {
				e.logger.Debug("receiver read error, continuing", "proto", proto, "index", index, "err", err, "inARow", errsInARow)
			}
			if !e.sleepCtx(readErrBackoff(errsInARow, e.readDeadline)) {
				bufPool.Put(buf)
				return
			}
		}
		bufPool.Put(buf)
	}
}

// drainErrQueue reads every queued ICMP error from socket and resolves the
// pings they refer to. It returns how many entries were read.
func (e *Engine) drainErrQueue(socket socketReader) int {
	events, err := socket.readErrQueue()
	if err != nil && e.debugOn() {
		e.logger.Debug("reading icmp error queue", "err", err)
	}
	for _, ev := range events {
		e.handleICMPError(ev)
	}
	return len(events)
}

// readErrBackoff returns the delay after the n-th consecutive transient read
// error: readErrBackoffMin doubling per error, capped at maxDelay.
func readErrBackoff(n int, maxDelay time.Duration) time.Duration {
	d := readErrBackoffMin << min(max(n-1, 0), 20)
	return min(d, maxDelay)
}

// sleepCtx sleeps for d or until the engine shuts down, reporting false if the
// engine shut down first.
func (e *Engine) sleepCtx(d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-e.ctx.Done():
		return false
	}
}

// handleReply parses a received datagram, matches it to an outstanding ping,
// and forwards a pingSuccess to the waiting Ping call.
func (e *Engine) handleReply(buf []byte, hopLimit int, peer net.Addr, receiveTime time.Time, proto protocol, index int) {
	echoReply, ok := parseEchoReply(buf)
	if !ok {
		if e.debugOn() {
			e.logger.Debug("parse reply failed", "proto", proto, "index", index, "err", errMessageTooShort)
		}
		return
	}

	ip, ok := peerAddr(peer)
	if !ok {
		if e.debugOn() {
			e.logger.Debug("unparseable reply peer", "proto", proto, "index", index, "peer", peer)
		}
		return
	}
	seq := sequence(echoReply.Seq)

	e.mu.Lock()
	p, ok := e.queue.get(ip, seq)
	if !ok {
		e.mu.Unlock()
		if e.debugOn() {
			e.logger.Debug("reply for unknown ping", "ip", ip, "seq", seq)
		}
		return
	}
	// Checked before the entry is removed: a reply that only names the right
	// address and sequence must not end the wait for the real one.
	if !replyMatches(p, buf, proto) {
		e.mu.Unlock()
		e.rejected.Add(1)
		if e.debugOn() {
			e.logger.Debug("reply does not match its echo request", "ip", ip, "seq", seq, "len", len(buf))
		}
		return
	}
	e.queue.remove(ip, seq)
	e.mu.Unlock()

	// The channel is buffered to the Ping's packet count and each packet
	// resolves at most once, so this never blocks. If the Ping already
	// returned, nobody reads it and the garbage collector takes it.
	p.sink.success <- pingSuccess{
		Pkt:      p.pkt,
		Send:     p.send,
		Received: receiveTime,
		RTT:      receiveTime.Sub(p.send),
		HopLimit: hopLimit,
	}
}

// replyMatches reports whether b, a datagram from the address and with the
// sequence of p, is the reply to p's echo request: an echo reply with code 0,
// of the request's length, carrying its nonce and payload. A reply longer
// than the read buffer arrives cut to it, and is compared that far.
func replyMatches(p *pending, b []byte, proto protocol) bool {
	want := byte(icmpTypeEchoReply6)
	if proto == proto4 {
		want = icmpTypeEchoReply4
	}
	if len(b) < echoHeaderLen || len(b) > receiveBufferMax || len(b) != min(int(p.wire), receiveBufferMax) {
		return false
	}
	if b[0] != want || b[1] != 0 {
		return false
	}
	data := b[echoHeaderLen:]
	from := 0
	if p.hasNonce {
		if len(data) < nonceLen || binary.BigEndian.Uint64(data) != p.nonce {
			return false
		}
		from = nonceLen
	}
	return bytes.Equal(data[from:], echoPattern[from:len(data)]) // bce:ok len(data) <= receiveBufferMax-echoHeaderLen, checked above
}

// RejectedReplies returns how many echo replies and ICMP errors named an
// outstanding echo request (its address and sequence number) but did not
// match it: wrong type, length, nonce or payload. Such a packet is ignored,
// and the request stays outstanding. A count that grows points at a host that
// changes echo payloads, or at forged replies.
func (e *Engine) RejectedReplies() uint64 { return e.rejected.Load() }

// peerAddr returns the address a reply came from, IPv4-mapped addresses
// unmapped and the IPv6 zone kept, so that it compares equal to the address
// the Ping was sent to. The ICMP sockets hand back a *net.UDPAddr, which is
// converted without going through its string form; any other net.Addr takes
// the string route.
func peerAddr(peer net.Addr) (netip.Addr, bool) {
	switch a := peer.(type) {
	case *net.UDPAddr:
		if a == nil {
			return netip.Addr{}, false
		}
		return ipZoneAddr(a.IP, a.Zone)
	case *net.IPAddr:
		if a == nil {
			return netip.Addr{}, false
		}
		return ipZoneAddr(a.IP, a.Zone)
	case nil:
		return netip.Addr{}, false
	}
	return peerAddrString(peer.String())
}

// ipZoneAddr converts a net.IP and zone to a netip.Addr.
func ipZoneAddr(ip net.IP, zone string) (netip.Addr, bool) {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return netip.Addr{}, false
	}
	addr = addr.Unmap()
	if zone != "" && addr.Is6() {
		addr = addr.WithZone(zone)
	}
	return addr, true
}

// peerAddrString parses the string form of a net.Addr: "host:port",
// "[host]:port" or a bare host.
func peerAddrString(s string) (netip.Addr, bool) {
	host, _, err := net.SplitHostPort(s)
	if err != nil {
		host = s
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

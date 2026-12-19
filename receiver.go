package icmpengine

import (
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
				e.handleReply((*buf)[:n], hopLimit, peer, receiveTime, proto, index)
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
			if errsInARow == 1 || errsInARow%readErrLogEvery == 0 {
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
	if err != nil {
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
	echoReply, err := ParseICMPEchoReply(buf)
	if err != nil {
		e.logger.Debug("parse reply failed", "proto", proto, "index", index, "err", err)
		return
	}

	host, _, err := net.SplitHostPort(peer.String())
	if err != nil {
		host = peer.String()
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		e.logger.Debug("unparseable reply peer", "proto", proto, "index", index, "peer", peer.String())
		return
	}
	seq := sequence(echoReply.Seq)

	e.mu.Lock()
	p, ok := e.queue.remove(ip, seq)
	if !ok {
		e.mu.Unlock()
		e.logger.Debug("reply for unknown ping", "ip", ip, "seq", seq)
		return
	}
	ch := e.successChs[ip]
	e.mu.Unlock()

	if ch != nil {
		// ch is buffered to the ping's packet count and each sequence resolves
		// at most once, so this never blocks. If the Ping already returned the
		// channel is orphaned and the send is simply discarded by the GC.
		ch <- pingSuccess{
			Seq:      seq,
			Send:     p.send,
			Received: receiveTime,
			RTT:      receiveTime.Sub(p.send),
			HopLimit: hopLimit,
		}
	}
}

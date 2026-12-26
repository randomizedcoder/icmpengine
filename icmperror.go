package icmpengine

import (
	"fmt"
	"net/netip"
	"syscall"
)

// ICMPErrorKind classifies why an echo request failed before its timeout.
type ICMPErrorKind uint8

const (
	// Unreachable: an ICMP/ICMPv6 Destination Unreachable (other than
	// fragmentation-needed) came back.
	Unreachable ICMPErrorKind = iota + 1
	// TimeExceeded: the TTL / hop limit ran out on the way (see WithTTL).
	TimeExceeded
	// PacketTooBig: IPv4 fragmentation-needed or ICMPv6 Packet Too Big; MTU
	// holds the next-hop MTU the router reported (see WithDontFragment).
	PacketTooBig
	// ParameterProblem: a router rejected a header field.
	ParameterProblem
	// LocalError: the local kernel refused to send the packet (Errno says why;
	// for EMSGSIZE, MTU holds the MTU the packet exceeded).
	LocalError
)

// String returns a short lower-case name for the kind.
func (k ICMPErrorKind) String() string {
	switch k {
	case Unreachable:
		return "unreachable"
	case TimeExceeded:
		return "time-exceeded"
	case PacketTooBig:
		return "packet-too-big"
	case ParameterProblem:
		return "parameter-problem"
	case LocalError:
		return "local-error"
	default:
		return fmt.Sprintf("ICMPErrorKind(%d)", uint8(k))
	}
}

// ICMPError describes one echo request that failed because of an ICMP error
// (or a local send error) rather than a timeout. Reported in Result.ICMPErrors.
type ICMPError struct {
	// Seq is the packet's index within the Ping (0..count-1).
	Seq int
	// From is the address that sent the ICMP error (often a router on the
	// path). It is the zero Addr for local errors.
	From netip.Addr
	Kind ICMPErrorKind
	// Type and Code are the raw ICMP (or ICMPv6) type and code; 0 for local
	// errors.
	Type, Code uint8
	// MTU is the reported MTU for PacketTooBig and local EMSGSIZE, else 0.
	MTU int
	// Errno is the kernel's errno for the error (e.g. EHOSTUNREACH).
	Errno syscall.Errno
}

// Error implements error.
func (e ICMPError) Error() string {
	s := fmt.Sprintf("icmpengine: seq %d: %s", e.Seq, e.Kind)
	if e.From.IsValid() {
		s += " from " + e.From.String()
	}
	if e.MTU > 0 {
		s += fmt.Sprintf(" (mtu %d)", e.MTU)
	}
	if e.Errno != 0 {
		s += ": " + e.Errno.Error()
	}
	return s
}

// icmpErrorEvent is one entry read from a socket's error queue: an ICMP error
// (or local error) about an echo request we sent.
type icmpErrorEvent struct {
	dst netip.Addr // original destination of the echo request
	err ICMPError  // Seq is filled in by the Ping that owns the packet
	// nonce is the first nonceLen payload bytes of the echo request, if the
	// error quoted that much of it (hasNonce). A router may quote only the
	// header.
	nonce    uint64
	seq      sequence // wire sequence of the echo request (valid if hasSeq)
	hasSeq   bool     // local errors carry no packet, hence no sequence
	hasNonce bool
}

// errorTrust is how far an ICMP error can be tied to an echo request.
type errorTrust uint8

const (
	// errorVerified: the error quotes the request's nonce, or the request has
	// none to quote (a payload under nonceLen bytes).
	errorVerified errorTrust = iota
	// errorUnverified: the error quotes less than the nonce, as RFC 792 lets
	// an IPv4 router do (the header and 8 bytes). It may be genuine.
	errorUnverified
	// errorRejected: the error quotes another nonce, or is an ICMPv6 error
	// that quotes none (RFC 4443 has it quote as much as fits).
	errorRejected
)

// verifyICMPError checks the error event against the echo request p, which has
// its address and sequence number.
func verifyICMPError(p *pending, ev icmpErrorEvent) errorTrust {
	switch {
	case !p.hasNonce:
		return errorVerified
	case ev.hasNonce && ev.nonce == p.nonce:
		return errorVerified
	case ev.hasNonce:
		return errorRejected
	case ev.dst.Is6():
		return errorRejected
	default:
		return errorUnverified
	}
}

// handleICMPError resolves the outstanding echo request an ICMP error refers
// to, so its Ping records the failure immediately instead of at timeout. s is
// the shard of the socket whose error queue held it: the one that sent the
// request.
// Events for unknown (addr, seq) — stale, already answered, or already timed
// out — are dropped.
func (e *Engine) handleICMPError(s *trackerShard, ev icmpErrorEvent) {
	if !ev.hasSeq {
		if e.debugOn() {
			e.logger.Debug("icmp error without sequence ignored", "dst", ev.dst, "err", ev.err)
		}
		return
	}
	s.mu.Lock()
	p, ok := s.queue.get(ev.dst, ev.seq)
	if !ok {
		s.mu.Unlock()
		if e.debugOn() {
			e.logger.Debug("icmp error for unknown ping", "dst", ev.dst, "seq", ev.seq, "kind", ev.err.Kind)
		}
		return
	}
	switch verifyICMPError(p, ev) {
	case errorRejected:
		s.mu.Unlock()
		e.rejected.Add(1)
		if e.debugOn() {
			e.logger.Debug("icmp error does not match its echo request", "dst", ev.dst, "seq", ev.seq, "kind", ev.err.Kind)
		}
		return
	case errorUnverified:
		// Kept for the timeout: the request stays outstanding, so the real
		// reply still counts, and an error nobody could check never turns a
		// reply into a failure.
		if p.icmpErr == nil {
			hint := ev.err
			p.icmpErr = &hint
		}
		s.mu.Unlock()
		if e.debugOn() {
			e.logger.Debug("icmp error without the nonce kept for the timeout", "dst", ev.dst, "seq", ev.seq, "kind", ev.err.Kind)
		}
		return
	case errorVerified:
	}
	s.queue.removeEntry(p)
	s.mu.Unlock()

	// Nobody else writes to p once it is removed, and the Ping reads it only
	// after it has the result.
	ie := ev.err
	p.icmpErr = &ie
	p.sink.results <- pingResult{Pkt: p.pkt, outcome: resultFailed} // never blocks: see pingSinkSize
}

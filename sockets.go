package icmpengine

// Non-privileged ICMP sockets (IPPROTO_ICMP), see https://lwn.net/Articles/422330/

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math/bits"
	"net/netip"

	"golang.org/x/net/icmp"
)

// configureSocket applies the per-socket IP options the engine sets once, at
// open time: DSCP marking, TTL / hop limit, the Don't-Fragment bit, and (on
// Linux) ICMP error and reply hop-limit reporting. IPv4
// exposes these only as persistent socket-level options, so they are set here
// rather than per packet.
func configureSocket(sock *icmp.PacketConn, p protocol, dscp, ttl int, dontFragment bool) error {
	if err := applyDSCP(sock, p, dscp); err != nil {
		return err
	}
	if err := applyTTL(sock, p, ttl); err != nil {
		return err
	}
	if err := applyDontFragment(sock, p, dontFragment); err != nil {
		return err
	}
	return enableErrQueue(sock, p)
}

// applyDSCP writes the 6-bit DSCP value into the socket's IPv4 ToS / IPv6
// Traffic Class byte (as dscp<<2). It is a no-op when dscp is 0.
func applyDSCP(sock *icmp.PacketConn, p protocol, dscp int) error {
	if dscp == 0 {
		return nil
	}
	tos := dscp << 2
	if p == proto4 {
		return sock.IPv4PacketConn().SetTOS(tos)
	}
	return sock.IPv6PacketConn().SetTrafficClass(tos)
}

// applyTTL sets the outgoing IPv4 TTL / IPv6 hop limit. It is a no-op when ttl
// is <= 0 (keep the kernel default).
func applyTTL(sock *icmp.PacketConn, p protocol, ttl int) error {
	if ttl <= 0 {
		return nil
	}
	if p == proto4 {
		return sock.IPv4PacketConn().SetTTL(ttl)
	}
	return sock.IPv6PacketConn().SetHopLimit(ttl)
}

// networkForProtocol / addressForProtocol give the icmp.ListenPacket arguments.
func networkForProtocol(p protocol) (network, address string) {
	if p == proto4 {
		return "udp4", "0.0.0.0"
	}
	return "udp6", "::"
}

// listenPacket and configure are indirections over icmp.ListenPacket and
// configureSocket so tests can inject per-family failures.
var (
	listenPacket = icmp.ListenPacket
	configure    = configureSocket
)

// pingGroupHint is appended to socket-open errors: the usual cause is the
// running gid being outside net.ipv4.ping_group_range.
const pingGroupHint = `hint: sudo sysctl -w net.ipv4.ping_group_range="0 2147483647"`

// openSockets opens the first non-privileged ICMP sockets of each enabled
// protocol: all of them, or one with WithAutoSockets, which opens more later
// (see grow).
// Each family is best-effort: a family whose sockets cannot be opened or configured
// is logged and skipped (Ping to it returns ErrFamilyUnavailable), so a host
// with IPv6 disabled still works for IPv4. It fails if no family opened, or if
// the family named by WithSource cannot bind to that source.
func (e *Engine) openSockets() error {
	e.mu.Lock()
	defer e.mu.Unlock()

	if e.socketsOpen {
		return nil
	}

	var errs []error
	for _, p := range e.protocols {
		socks, err := e.openFamily(p)
		if err != nil && e.source.IsValid() && e.source.Is4() == (p == proto4) {
			// An explicitly requested source that cannot be used is a
			// configuration error, not a missing family: fail Start.
			_ = e.closeSocketsLocked() // the bind error is the one worth reporting
			return err
		}
		if err != nil {
			e.logger.Warn("icmp socket unavailable, family disabled", "proto", p, "err", err)
			errs = append(errs, err)
			continue
		}
		e.sockets[p] = socks
		e.available[p] = true
	}
	if len(e.sockets) == 0 {
		errs = append(errs, errors.New(pingGroupHint))
		return errors.Join(errs...)
	}

	e.socketsOpen = true
	return nil
}

// openFamily opens the sockets in use for one protocol, or none: if one fails it
// closes those before it. The result has room for all nSockets, nil where not
// opened. Assumes e.mu is held.
func (e *Engine) openFamily(p protocol) ([]*icmp.PacketConn, error) {
	socks := make([]*icmp.PacketConn, e.nSockets)
	for i := range e.Sockets() {
		sock, err := e.openSocket(p)
		if err != nil {
			for _, s := range socks[:i] {
				_ = s.Close() // the open error is the one worth reporting
			}
			return nil, err
		}
		socks[i] = sock
	}
	return socks, nil
}

// socketIndex returns which of a family's n sockets addr uses: always the same
// one, so a target sees one ICMP identifier and its packets take one path
// through ECMP and RSS. It runs for every reply, so it mixes the address with
// one multiplication, and scales the result to n with another, not a division.
func socketIndex(addr netip.Addr, n int) int {
	if n <= 1 {
		return 0
	}
	var high, low uint64
	if addr.Is4() || addr.Is4In6() {
		// Half the time of As16, whose result the compiler copies.
		b := addr.As4()
		low = uint64(binary.BigEndian.Uint32(b[:]))
	} else {
		b := addr.As16()
		high, low = binary.BigEndian.Uint64(b[:8]), binary.BigEndian.Uint64(b[8:])
	}
	// The constants only have to be odd and look random. These are the
	// fractions of the golden ratio and of the square root of 3.
	hi, lo := bits.Mul64(high^0x9e3779b97f4a7c15, low^0xbb67ae8584caa73b)
	index, _ := bits.Mul64((hi^lo)*0x9e3779b97f4a7c15, uint64(n))
	return int(index) //nolint:gosec // below n
}

// openSocket opens and configures one socket for one protocol. Assumes e.mu
// is held.
func (e *Engine) openSocket(p protocol) (*icmp.PacketConn, error) {
	network, address := networkForProtocol(p)
	// Bind to the configured source for its own family; the other family
	// keeps the wildcard address.
	if e.source.IsValid() && e.source.Is4() == (p == proto4) {
		address = e.source.String()
	}
	sock, err := listenPacket(network, address)
	if err != nil {
		return nil, fmt.Errorf("icmpengine: opening %s socket: %w", network, err)
	}
	if err := configure(sock, p, e.dscp, e.ttl, e.dontFragment); err != nil {
		_ = sock.Close()
		return nil, fmt.Errorf("icmpengine: configuring %s socket: %w", network, err)
	}
	if e.kernelTS {
		// Best effort: without stamps, replies are timed when read.
		if err := enableTimestamps(sock, p); err != nil {
			e.logger.Warn("kernel receive timestamps unavailable, timing replies when read", "proto", p, "err", err)
		}
	}
	return sock, nil
}

// closeSockets closes all open sockets. It must be called after the receivers
// have stopped.
func (e *Engine) closeSockets() error {
	e.mu.Lock()
	defer e.mu.Unlock()

	if !e.socketsOpen {
		return nil
	}
	return e.closeSocketsLocked()
}

// closeSocketsLocked closes every open socket. Assumes e.mu is held.
func (e *Engine) closeSocketsLocked() error {
	var errs []error
	for _, p := range e.protocols {
		for _, s := range e.sockets[p] {
			if s == nil {
				continue // never needed
			}
			if err := s.Close(); err != nil {
				errs = append(errs, err)
			}
		}
		delete(e.sockets, p)
	}
	clear(e.available)
	e.socketsOpen = false
	return errors.Join(errs...)
}

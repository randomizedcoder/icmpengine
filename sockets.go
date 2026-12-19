package icmpengine

// Non-privileged ICMP sockets (IPPROTO_ICMP), see https://lwn.net/Articles/422330/

import (
	"errors"
	"fmt"

	"github.com/go-cmd/cmd"
	"golang.org/x/net/icmp"
)

// configureSocket applies the per-socket IP options the engine sets once, at
// open time: DSCP marking, TTL / hop limit and the Don't-Fragment bit. IPv4
// exposes these only as persistent socket-level options, so they are set here
// rather than per packet.
func configureSocket(sock *icmp.PacketConn, p protocol, dscp, ttl int, dontFragment bool) error {
	if err := applyDSCP(sock, p, dscp); err != nil {
		return err
	}
	if err := applyTTL(sock, p, ttl); err != nil {
		return err
	}
	return applyDontFragment(sock, p, dontFragment)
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

// openSockets opens one non-privileged ICMP socket per enabled protocol. Each
// family is best-effort: a family whose socket cannot be opened or configured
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
		sock, err := e.openSocket(p)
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
		e.sockets[p] = sock
		e.available[p] = true
	}
	if len(e.sockets) == 0 {
		errs = append(errs, errors.New(pingGroupHint))
		return errors.Join(errs...)
	}

	e.socketsOpen = true
	return nil
}

// openSocket opens and configures the socket for one protocol. If the listen
// fails and WithHackSysctl was set and the engine is running as root, it tries
// the sysctl workaround once before retrying. Assumes e.mu is held.
func (e *Engine) openSocket(p protocol) (*icmp.PacketConn, error) {
	network, address := networkForProtocol(p)
	// Bind to the configured source for its own family; the other family
	// keeps the wildcard address.
	if e.source.IsValid() && e.source.Is4() == (p == proto4) {
		address = e.source.String()
	}
	var (
		sock      *icmp.PacketConn
		listenErr error
	)
	for retries := 0; retries < openSocketsRetries; retries++ {
		sock, listenErr = listenPacket(network, address)
		if listenErr == nil {
			break
		}
		if e.hackSysctl && e.hackSysctlOnce() {
			continue
		}
		break
	}
	if listenErr != nil {
		return nil, fmt.Errorf("icmpengine: opening %s socket: %w", network, listenErr)
	}
	if err := configure(sock, p, e.dscp, e.ttl, e.dontFragment); err != nil {
		_ = sock.Close()
		return nil, fmt.Errorf("icmpengine: configuring %s socket: %w", network, err)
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
		if s, ok := e.sockets[p]; ok {
			if err := s.Close(); err != nil {
				errs = append(errs, err)
			}
			delete(e.sockets, p)
		}
	}
	clear(e.available)
	e.socketsOpen = false
	return errors.Join(errs...)
}

// hackSysctlOnce runs "sysctl -w net.ipv4.ping_group_range=0 2147483647" when
// running as root. It reports whether it attempted the change. Assumes the
// engine mutex is held. Requires root (euid 0).
func (e *Engine) hackSysctlOnce() bool {
	if e.eid != 0 {
		return false
	}
	sysctlCmd := cmd.NewCmd(`sysctl`, `-w`, `net.ipv4.ping_group_range=0 2147483647`)
	status := <-sysctlCmd.Start()
	e.logger.Debug("hack sysctl ping_group_range", "exit", status.Exit)
	return true
}

package icmpengine

import (
	"net/netip"
	"time"
)

// SetResponder installs a test-only simulated responder used by the deterministic
// (synctest) tests. In fake-success mode the engine delivers a success after the
// returned rtt when respond is true and rtt is within the ping's timeout;
// otherwise the ping times out. Install it before Start. Passing nil clears it.
// seq is the packet index within the Ping (0..count-1), not the wire sequence.
func (e *Engine) SetResponder(fn func(addr netip.Addr, seq int) (rtt time.Duration, respond bool)) {
	e.responder = fn
}

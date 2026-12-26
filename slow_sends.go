package icmpengine

import "sync/atomic"

// slowSends is how the Pings tell the governor that a packet waited longer than slowSend to
// be sent. A Ping knows that right after its write, at the cost of a comparison, while the
// waits that the shards count are seen only with the Ping's next packet, and once a sample.
//
// Under an overload nearly every send is slow. So telling it again, before the governor has
// looked, only reads seen.
type slowSends struct {
	seen atomic.Bool   // since the last look
	wake chan struct{} // holds one signal, sent when seen is set
}

func newSlowSends() slowSends { return slowSends{wake: make(chan struct{}, 1)} }

// tell says that a send was slow. It never blocks.
func (l *slowSends) tell() {
	if l.seen.Load() || l.seen.Swap(true) {
		return
	}
	select {
	case l.wake <- struct{}{}:
	default:
	}
}

// take returns whether any send was slow since the last call. Only the governor uses it.
func (l *slowSends) take() bool {
	if !l.seen.Swap(false) {
		return false
	}
	// The signal is about what was just seen. If it is about a packet since then, seen is
	// set, and the governor looks again soon, as it does after each look with slow sends.
	select {
	case <-l.wake:
	default:
	}
	return true
}

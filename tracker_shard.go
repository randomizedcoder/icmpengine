package icmpengine

import (
	mrand "math/rand/v2"
	"net/netip"
	"sync"
	"time"
)

// trackerShard holds the outstanding requests sent from one socket, and the
// expirer that times them out. There is one per socket index, shared by the
// IPv4 and the IPv6 socket with that index. The kernel delivers a reply, or an
// ICMP error, to the socket that sent the request, so a receiver looks only in
// the shard of its own socket (receiverShard), and receivers of different
// sockets never want the same lock. If a system gives a reply to other ping
// sockets too, those do not find its request and ignore it.
//
// No code holds the locks of two shards, or one of them together with
// Engine.mu.
type trackerShard struct {
	// expiryTimer is the expirer's sleep timer. At most one expirer runs at a
	// time (expirerRun), and one that stops has finished with the timer before
	// it clears the flag, so the next one can reuse it.
	expiryTimer sleepTimer
	// wake tells a sleeping expirer that a request was pushed that expires
	// before sleepUntil. It holds one signal, and a push never blocks on it.
	wake chan struct{}

	// mu guards every field below.
	mu         sync.Mutex
	expirerRun bool
	// sleepUntil is the expiry the expirer last went to sleep for.
	sleepUntil time.Time
	queue      expiryTracker
	// nonces makes the nonce of each echo request. ChaCha8 is
	// cryptographically strong; the seed comes from crypto/rand in New.
	nonces *mrand.ChaCha8
	// active counts the Pings in flight per address. The tracker forgets an
	// address when its last Ping ends.
	active map[netip.Addr]int
	// packets, sendWait and replyWait count what the governor samples: the
	// packets registered, the replies that came in time for one, how long packets waited to be sent, and how long
	// replies waited to be read. See samplePressure.
	packets, replies    uint64
	sendWait, replyWait time.Duration
	waits               waitSlots // the same waits, by time
}

// newTrackerShard returns an empty shard. All of an engine have the same epoch.
func newTrackerShard(b Backend, seed [32]byte, epoch time.Time) *trackerShard {
	s := &trackerShard{
		wake:   make(chan struct{}, 1),
		queue:  newExpiryTracker(b),
		nonces: mrand.NewChaCha8(seed),
		active: make(map[netip.Addr]int),
		waits:  waitSlots{epoch: epoch},
	}
	s.waits.cur = &s.waits.ring[0]
	return s
}

// countReplyWait counts how long a reply waited to be read, in the slot of the
// time when it was. The caller holds s.mu.
func (s *trackerShard) countReplyWait(slot *waitSlot, d time.Duration) {
	s.replyWait += d
	slot.reply += d
}

// shardFor returns the shard, and so the socket, that a request to addr is to
// use. It is only for sending: what comes back is looked up in the shard of the
// socket it came to.
func (e *Engine) shardFor(addr netip.Addr) *trackerShard {
	return e.shards[socketIndex(addr, e.Sockets())]
}

// receiverShard returns the shard of the socket that a family's index-th
// receiver reads: the receivers of socket 0 come first; see startReceivers.
func (e *Engine) receiverShard(proto protocol, index int) *trackerShard {
	return e.shards[index/e.receivers[proto]]
}

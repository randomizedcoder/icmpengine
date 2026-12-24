package icmpengine

import (
	mrand "math/rand/v2"
	"net/netip"
	"sync"
	"time"
)

// trackerShard holds the outstanding requests of the targets that hash to it,
// and the expirer that times them out. There is one per socket index, shared by
// the IPv4 and the IPv6 socket with that index. The kernel delivers a reply to
// the socket that sent its request, so the receivers of different sockets
// rarely want the same shard.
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
}

func newTrackerShard(b Backend, seed [32]byte) *trackerShard {
	return &trackerShard{
		wake:   make(chan struct{}, 1),
		queue:  newExpiryTracker(b),
		nonces: mrand.NewChaCha8(seed),
		active: make(map[netip.Addr]int),
	}
}

// shardFor returns the shard of the requests to addr: the one with the index
// of the socket they leave from.
func (e *Engine) shardFor(addr netip.Addr) *trackerShard {
	return e.shards[socketIndex(addr, len(e.shards))]
}

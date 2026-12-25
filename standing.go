package icmpengine

import "time"

// A queue that absorbs a bunch of packets drains again; one that never does means
// that packets come faster than they are taken. CoDel (RFC 8289) tells them apart
// by the least there was over a while: the standing queue. The shards count the
// waits in slots of time for that, next to their sums.

const (
	// slotTime is the resolution, and standingSlots how many slots make a sample:
	// one governorTick.
	slotTime      = 10 * time.Millisecond
	standingSlots = int(governorTick / slotTime)
	// standingRank is which slot counts, the shortest queue being the first. The
	// third: when the process is held up nothing is taken, and two such slots must
	// not hide a queue.
	standingRank = 3

	// standingSendQueue and standingReplyQueue are the standing queues per socket
	// above which standingPolicy grows. They are lower than growSendQueue and
	// growReplyQueue, as a queue that never drains is a fault at any length.
	standingSendQueue  = 8
	standingReplyQueue = 64
)

// waitSlot sums the waits counted during one slotTime, the n-th since the epoch.
type waitSlot struct {
	n           int64
	send, reply time.Duration
}

// waitSlots holds the latest slots of a shard, under its lock. There are more
// than a sample needs, as the governor can be late.
type waitSlots struct {
	epoch time.Time
	cur   *waitSlot // the latest slot
	end   time.Time // of cur
	ring  [32]waitSlot
}

// at returns the slot of a time, or the latest one if that is later: a receiver can
// wait for the lock after it has read a batch.
func (w *waitSlots) at(t time.Time) *waitSlot {
	if t.Before(w.end) { // nearly always, and cheap
		return w.cur
	}
	return w.advance(t)
}

func (w *waitSlots) advance(t time.Time) *waitSlot {
	n := max(int64(t.Sub(w.epoch)/slotTime), 0)
	w.cur = &w.ring[n%int64(len(w.ring))]
	*w.cur = waitSlot{n: n}
	w.end = w.epoch.Add(time.Duration(n+1) * slotTime)
	return w.cur
}

// take adds the slots before the n-th to those of a sample, and empties them.
func (w *waitSlots) take(n int64, sum *[standingSlots]waitSlot) {
	for i := range sum {
		from := n - 1 - int64(i)
		if from < 0 {
			return
		}
		s := &w.ring[from%int64(len(w.ring))]
		if s.n != from {
			continue // nothing was counted then
		}
		sum[i].send += s.send
		sum[i].reply += s.reply
		s.send, s.reply = 0, 0
	}
}

// standing returns the packets that stand to be sent, and the replies that stand
// to be read, over the slots of a sample.
func standing(slots *[standingSlots]waitSlot) (send, reply float64) {
	var a, b [standingRank]time.Duration // the least ones, in order
	for i := range a {
		a[i], b[i] = 1<<63-1, 1<<63-1
	}
	insert := func(least *[standingRank]time.Duration, d time.Duration) {
		for i := range least {
			if d < least[i] {
				d, least[i] = least[i], d
			}
		}
	}
	for i := range slots {
		insert(&a, slots[i].send)
		insert(&b, slots[i].reply)
	}
	return float64(a[standingRank-1]) / float64(slotTime), float64(b[standingRank-1]) / float64(slotTime)
}

// newStandingPolicy returns the policy that looks at the standing queues, as CoDel
// does for packets and Shenango for the cores of a process.
func newStandingPolicy(limit int) *thresholdPolicy {
	return &thresholdPolicy{
		ladder: ladder{limit: limit, sockets: 1}, trial: newTrial(),
		queues:    func(s pressureSample) (float64, float64) { return s.standSend, s.standReply },
		sendLimit: standingSendQueue, replyLimit: standingReplyQueue,
	}
}

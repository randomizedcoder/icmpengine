package icmpengine

import (
	"math/bits"
	"sync/atomic"
	"time"
)

// readDelayBounds is the number of bounded read-delay buckets: upper bounds
// of 1 µs doubling to 2^21 µs (about 2.1 s). One more bucket counts the rest.
const readDelayBounds = 22

// readDelayHist counts one receiver's read delays. Only that receiver adds to
// it, so its cache lines are not shared with other receivers.
type readDelayHist struct {
	counts [readDelayBounds + 1]atomic.Uint64
	_      [64]byte // keep the next receiver's counts off these cache lines
}

// readDelayBucket returns the bucket of a read delay d: the smallest i with
// d <= 1µs<<i, or readDelayBounds if d is past them all.
func readDelayBucket(d time.Duration) int {
	if d <= time.Microsecond {
		return 0
	}
	us := uint64((d + time.Microsecond - 1) / time.Microsecond) // d rounded up to whole µs, >= 2
	return min(bits.Len64(us-1), readDelayBounds)
}

// recordReadDelay counts a reply's read delay against receiver index of
// family proto. A receiver the engine was not sized for is not counted.
func (e *Engine) recordReadDelay(proto protocol, index int, d time.Duration) {
	recordDelay(&e.readDelays, proto, index, d)
}

// recordWriteDelay counts a reply's write delay, as recordReadDelay. The
// receiver that matched the reply records it, so the counts stay per
// receiver rather than shared by every sender.
func (e *Engine) recordWriteDelay(proto protocol, index int, d time.Duration) {
	recordDelay(&e.writeDelays, proto, index, d)
}

func recordDelay(hs *[2][]readDelayHist, proto protocol, index int, d time.Duration) {
	f := 0
	if proto == proto6 {
		f = 1
	}
	if index < 0 || index >= len(hs[f]) {
		return
	}
	hs[f][index].counts[readDelayBucket(d)].Add(1)
}

// DelayHistogram counts replies by a delay (see ReadDelays and WriteDelays).
// Counts[i] is the number of replies with a delay in (Bounds[i-1],
// Bounds[i]]; the last count, one past Bounds, is those above every bound.
type DelayHistogram struct {
	Bounds []time.Duration
	Counts []uint64
}

// Total returns the number of replies counted.
func (h DelayHistogram) Total() uint64 {
	var n uint64
	for _, c := range h.Counts {
		n += c
	}
	return n
}

// ReadDelays returns the read delays of every matched reply that had a kernel
// receive time (see WithKernelTimestamps), since the engine was created,
// including replies that then counted as late: the time from when the kernel
// received a reply to when the engine read it, which is how long it waited in
// the socket's queue. Replies timed when read are not counted, so the Total
// is 0 off Linux or with kernel timestamps off.
func (e *Engine) ReadDelays() DelayHistogram { return sumDelays(&e.readDelays) }

// WriteDelays returns the write delays of every reply that succeeded, since
// the engine was created: the time from when its request was registered (its
// timeout starts then) to when the write of it returned, which is how long it
// waited to be sent. The RTT counts from the write; a reply read before the
// write's time was stored is timed from registration and not counted here.
func (e *Engine) WriteDelays() DelayHistogram { return sumDelays(&e.writeDelays) }

func sumDelays(hs *[2][]readDelayHist) DelayHistogram {
	h := DelayHistogram{
		Bounds: make([]time.Duration, readDelayBounds),
		Counts: make([]uint64, readDelayBounds+1),
	}
	for i := range h.Bounds {
		h.Bounds[i] = time.Microsecond << i
	}
	for f := range hs {
		for r := range hs[f] {
			for i := range h.Counts {
				h.Counts[i] += hs[f][r].counts[i].Load()
			}
		}
	}
	return h
}

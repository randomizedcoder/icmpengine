package icmpengine

import (
	"net/netip"
	"time"
)

// batchOutcome is what became of one datagram of a batch.
type batchOutcome uint8

const (
	batchUnparsed batchOutcome = iota // too short, or no source address
	batchUnknown                      // names no outstanding request
	batchRejected                     // names one but does not match it
	batchLate                         // matched, arrived after the timeout
	batchSuccess                      // matched in time
)

// batchKey is a datagram's address and sequence, found before the lock.
type batchKey struct {
	ip  netip.Addr
	seq sequence
	ok  bool
}

// batchResult is one datagram's outcome, acted on after the lock.
type batchResult struct {
	outcome batchOutcome
	sink    *pingSink
	success pingSuccess
	// delay is the read delay, if stamped.
	delay   time.Duration
	stamped bool
	// writeDelay is the wait from registration to the write, if wrote.
	writeDelay time.Duration
	wrote      bool
	late       time.Duration // how late a late reply arrived
}

// batchScratch is one receiver's working space for handleBatch, allocated
// once.
type batchScratch struct {
	keys    []batchKey
	results []batchResult
}

func newBatchScratch(size int) *batchScratch {
	return &batchScratch{keys: make([]batchKey, 0, size), results: make([]batchResult, 0, size)}
}

// handleBatch matches a batch of datagrams, read at receiveTime, to their
// requests as handleReplyMsg does one, taking the engine lock once for the
// batch: parsing comes before it, and the successes go to their Pings after.
func (e *Engine) handleBatch(msgs []rxMsg, receiveTime time.Time, proto protocol, index int, sc *batchScratch) {
	keys := sc.keys[:0]
	for i := range msgs {
		m := &msgs[i]
		r, ok := parseEchoReply(m.b)
		keys = append(keys, batchKey{ip: m.addr, seq: sequence(r.Seq), ok: ok && m.addr.IsValid()})
	}
	results := sc.results[:0]
	var rejected, late uint64

	e.mu.Lock()
	for i, k := range keys {
		res := batchResult{}
		if !k.ok {
			results = append(results, res)
			continue
		}
		p, ok := e.queue.get(k.ip, k.seq)
		switch {
		case !ok:
			res.outcome = batchUnknown
		case !replyMatches(p, msgs[i].b, proto): // bce:ok keys and msgs have the same length
			res.outcome = batchRejected
			rejected++
		default:
			arrival, stamped := arrivalTime(msgs[i].meta.kernel, receiveTime, p.send) // bce:ok as above
			res.stamped, res.delay = stamped, receiveTime.Sub(arrival)
			if arrival.After(p.expiry) {
				res.outcome, res.late = batchLate, arrival.Sub(p.expiry)
				late++
				break
			}
			e.queue.remove(k.ip, k.seq)
			res.outcome, res.sink = batchSuccess, p.sink
			sent, wrote := wireSend(p, arrival)
			res.wrote, res.writeDelay = wrote, sent.Sub(p.send)
			res.success = pingSuccess{Pkt: p.pkt, Send: sent, Received: arrival, RTT: arrival.Sub(sent), HopLimit: msgs[i].meta.hopLimit} // bce:ok as above
		}
		results = append(results, res)
	}
	e.mu.Unlock()

	if rejected > 0 {
		e.rejected.Add(rejected)
	}
	if late > 0 {
		e.late.Add(late)
	}
	debug := e.debugOn()
	for i := range results {
		r := &results[i]
		if r.stamped {
			e.recordReadDelay(proto, index, r.delay)
		}
		if r.wrote {
			e.recordWriteDelay(proto, index, r.writeDelay)
		}
		if r.outcome == batchSuccess {
			// Buffered to the Ping's count, as in handleReplyMsg: never blocks.
			r.sink.success <- r.success
			r.sink = nil // the scratch must not keep the Ping alive
			continue
		}
		if debug {
			k := keys[i] // bce:ok same length
			switch r.outcome {
			case batchUnparsed:
				e.logger.Debug("parse reply failed", "proto", proto, "index", index, "err", errMessageTooShort)
			case batchUnknown:
				e.logger.Debug("reply for unknown ping", "ip", k.ip, "seq", k.seq)
			case batchRejected:
				e.logger.Debug("reply does not match its echo request", "ip", k.ip, "seq", k.seq, "len", len(msgs[i].b)) // bce:ok same length
			case batchLate:
				e.logger.Debug("reply after its timeout", "ip", k.ip, "seq", k.seq, "late", r.late)
			}
		}
	}
	sc.keys, sc.results = keys[:0], results[:0]
}

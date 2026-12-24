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

// batchKey is a datagram's address, its shard and its sequence, found before
// the lock.
type batchKey struct {
	ip    netip.Addr
	shard *trackerShard // nil if the datagram could not be parsed
	seq   sequence
}

// batchResult is one datagram's outcome, acted on after the lock.
type batchResult struct {
	sink       *pingSink
	success    pingResult
	delay      time.Duration // the read delay, if stamped
	writeDelay time.Duration // from registration to the write, if wrote
	late       time.Duration // how late a late reply arrived
	outcome    batchOutcome
	stamped    bool
	wrote      bool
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
// requests as handleReplyMsg does one. Parsing comes before the lock, and the
// successes go to their Pings after it. A shard's lock is taken once for each
// run of replies from that shard. That is nearly always the whole batch, but it
// is never relied on: anyone can send this socket a datagram.
func (e *Engine) handleBatch(msgs []rxMsg, receiveTime time.Time, proto protocol, index int, sc *batchScratch) {
	keys := sc.keys[:0]
	for i := range msgs {
		m := &msgs[i]
		r, ok := parseEchoReply(m.b)
		k := batchKey{ip: m.addr, seq: sequence(r.Seq)}
		if ok && m.addr.IsValid() {
			k.shard = e.shardFor(m.addr)
		}
		keys = append(keys, k)
	}
	results := sc.results[:0]
	var rejected, late uint64

	var s *trackerShard // the one whose lock is held
	for i, k := range keys {
		res := batchResult{}
		if k.shard == nil {
			results = append(results, res)
			continue
		}
		if k.shard != s {
			if s != nil {
				s.mu.Unlock()
			}
			s = k.shard
			s.mu.Lock()
			if e.onBatchLock != nil {
				e.onBatchLock()
			}
		}
		p, ok := s.queue.get(k.ip, k.seq)
		switch {
		case !ok:
			res.outcome = batchUnknown
		case !replyMatches(p, msgs[i].b, proto): //nolint:gosec // bce:ok keys and msgs have the same length
			res.outcome = batchRejected
			rejected++
		default:
			arrival, stamped := arrivalTime(msgs[i].meta.kernel, receiveTime, p.send) //nolint:gosec // bce:ok as above
			res.stamped, res.delay = stamped, receiveTime.Sub(arrival)
			if arrival.After(p.expiry) {
				res.outcome, res.late = batchLate, arrival.Sub(p.expiry)
				late++
				break
			}
			s.queue.removeEntry(p)
			res.outcome, res.sink = batchSuccess, p.sink
			sent, wrote := wireSend(p, arrival)
			res.wrote, res.writeDelay = wrote, sent.Sub(p.send)
			res.success = pingResult{Pkt: p.pkt, RTT: arrival.Sub(sent), HopLimit: msgs[i].meta.hopLimit} //nolint:gosec // bce:ok as above
		}
		results = append(results, res)
	}
	if s != nil {
		s.mu.Unlock()
	}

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
			r.sink.results <- r.success // never blocks: see pingSinkSize
			r.sink = nil                // the scratch must not keep the Ping alive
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
				e.logger.Debug("reply does not match its echo request", "ip", k.ip, "seq", k.seq, "len", len(msgs[i].b)) //nolint:gosec // bce:ok same length
			case batchLate:
				e.logger.Debug("reply after its timeout", "ip", k.ip, "seq", k.seq, "late", r.late)
			}
		}
	}
	sc.keys, sc.results = keys[:0], results[:0]
}

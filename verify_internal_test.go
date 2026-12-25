package icmpengine

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"
)

// TestReplyMatches covers what makes a datagram the reply to an echo request,
// beyond coming from its address with its sequence number.
func TestReplyMatches(t *testing.T) {
	const full = receiveBufferMax - echoHeaderLen // payload that just fits the read buffer
	tests := []struct {
		description string
		proto       protocol
		payload     int                   // of the echo request
		change      func(b []byte) []byte // what differs from the right reply
		expected    bool
	}{
		{"positive: no payload", proto4, 0, nil, true},
		{"positive: 56-byte payload", proto4, 56, nil, true},
		{"positive: ipv6", proto6, 56, nil, true},
		{"positive: ipv6, no payload", proto6, 0, nil, true},
		{"boundary: 7-byte payload, no nonce", proto4, 7, nil, true},
		{"boundary: 8-byte payload, all nonce", proto4, 8, nil, true},
		{"boundary: 9-byte payload", proto4, 9, nil, true},
		{"boundary: reply fills the read buffer", proto4, full, nil, true},
		{"boundary: reply one byte over the read buffer arrives cut", proto4, full + 1, func(b []byte) []byte { return b[:receiveBufferMax] }, true},
		{"positive: 1400-byte payload arrives cut", proto4, 1400, func(b []byte) []byte { return b[:receiveBufferMax] }, true},
		{"boundary: the largest payload arrives cut", proto4, maxPayloadSize, func(b []byte) []byte { return b[:receiveBufferMax] }, true},

		{"negative: an echo request, not a reply", proto4, 56, func(b []byte) []byte { b[0] = icmpTypeEchoRequest4; return b }, false},
		{"negative: ipv6 reply type on the ipv4 socket", proto4, 56, func(b []byte) []byte { b[0] = icmpTypeEchoReply6; return b }, false},
		{"negative: ipv4 reply type on the ipv6 socket", proto6, 56, func(b []byte) []byte { b[0] = icmpTypeEchoReply4; return b }, false},
		{"negative: code 1", proto4, 56, func(b []byte) []byte { b[1] = 1; return b }, false},
		{"negative: one byte short", proto4, 56, func(b []byte) []byte { return b[:len(b)-1] }, false},
		{"negative: one byte long", proto4, 56, func(b []byte) []byte { return append(b, 56) }, false},
		{"negative: header only for a request with payload", proto4, 56, func(b []byte) []byte { return b[:echoHeaderLen] }, false},
		{"negative: payload for a request without", proto4, 0, func(b []byte) []byte { return append(b, 0) }, false},
		{"negative: first nonce byte differs", proto4, 56, func(b []byte) []byte { b[echoHeaderLen] ^= 1; return b }, false},
		{"negative: last nonce byte differs", proto4, 56, func(b []byte) []byte { b[echoHeaderLen+nonceLen-1] ^= 1; return b }, false},
		{"negative: nonce is zero", proto4, 56, func(b []byte) []byte { clear(b[echoHeaderLen : echoHeaderLen+nonceLen]); return b }, false},
		{"negative: nonce is the plain pattern", proto4, 56, func(b []byte) []byte { copy(b[echoHeaderLen:], echoPattern[:nonceLen]); return b }, false},
		{"negative: first pattern byte differs", proto4, 56, func(b []byte) []byte { b[echoHeaderLen+nonceLen] ^= 1; return b }, false},
		{"negative: last pattern byte differs", proto4, 56, func(b []byte) []byte { b[len(b)-1] ^= 1; return b }, false},
		{"negative: 7-byte payload, a pattern byte differs", proto4, 7, func(b []byte) []byte { b[echoHeaderLen] ^= 1; return b }, false},
		{"negative: cut reply shorter than the read buffer", proto4, 1400, func(b []byte) []byte { return b[:receiveBufferMax-1] }, false},
		{"negative: cut reply, last byte read differs", proto4, 1400, func(b []byte) []byte { b[receiveBufferMax-1] ^= 1; return b[:receiveBufferMax] }, false},
		{"negative: longer than the read buffer", proto4, 1400, func(b []byte) []byte { return b[:receiveBufferMax+1] }, false},
		{"corner: empty datagram", proto4, 0, func([]byte) []byte { return nil }, false},
		{"corner: 7 bytes, less than a header", proto4, 0, func(b []byte) []byte { return b[:7] }, false},
		{"corner: a byte changed past the read buffer is not seen", proto4, 1400, func(b []byte) []byte { b[receiveBufferMax] ^= 1; return b[:receiveBufferMax] }, true},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			p := &pending{
				wire: uint16(echoHeaderLen + tc.payload), nonce: replyNonce, hasNonce: tc.payload >= nonceLen, //nolint:gosec // <= 65508
			}
			b := matchingReply(tc.proto, 7, tc.payload)
			if tc.change != nil {
				b = tc.change(b)
			}
			if got := replyMatches(p, b, tc.proto); got != tc.expected {
				t.Errorf("replyMatches = %t, want %t", got, tc.expected)
			}
		})
	}
}

// TestHandleReplyRejects checks that a reply that does not match is ignored
// and counted, and leaves the ping waiting for the right one.
func TestHandleReplyRejects(t *testing.T) {
	var (
		addr = netip.MustParseAddr("192.0.2.1")
		peer = &net.UDPAddr{IP: net.IP{192, 0, 2, 1}}
		now  = time.Unix(1_700_000_000, 500)
		good = func() []byte { return matchingReply(proto4, 7, 56) }
		bad  = func() []byte { b := good(); b[echoHeaderLen] ^= 1; return b } // wrong nonce
	)
	type result struct {
		delivered int
		rejected  uint64
		left      int // entries still outstanding
	}
	tests := []struct {
		description string
		replies     [][]byte
		expected    result
	}{
		{"positive: the reply is accepted", [][]byte{good()}, result{1, 0, 0}},
		{"negative: a forged reply is ignored and the ping still waits", [][]byte{bad()}, result{0, 1, 1}},
		{"positive: the real reply after a forged one is accepted", [][]byte{bad(), good()}, result{1, 1, 0}},
		{"negative: many forged replies, then the real one", [][]byte{bad(), bad(), bad(), good()}, result{1, 3, 0}},
		{"corner: a forged reply after the real one finds no ping, and is not counted", [][]byte{good(), bad()}, result{1, 0, 0}},
		{"corner: a second real reply is not delivered twice", [][]byte{good(), good()}, result{1, 0, 0}},
		{"boundary: no reply", nil, result{0, 0, 1}},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			for _, bk := range []Backend{BackendHeap, BackendBTree, BackendDaryHeap, BackendRadix, BackendPairing, BackendTimingWheel} {
				e, arm := replyEngine(t, addr, 7, 56, false, WithExpiryBackend(bk))
				arm()
				p, _ := e.shards[0].queue.get(addr, 7)
				for _, b := range tc.replies {
					e.handleReply(e.shards[0], b, 64, peer, now, proto4, 0)
				}
				got := result{delivered: len(p.sink.results), rejected: e.RejectedReplies(), left: e.shards[0].queue.len()}
				if got != tc.expected {
					t.Errorf("%s: %+v, want %+v", bk, got, tc.expected)
				}
			}
		})
	}
}

// TestHandleICMPErrorNonce checks an ICMP error against the nonce of the echo
// request it quotes. An error that quotes less than the nonce is kept as a
// hint and the request stays outstanding.
func TestHandleICMPErrorNonce(t *testing.T) {
	var (
		v4 = netip.MustParseAddr("192.0.2.1")
		v6 = netip.MustParseAddr("2001:db8::1")
	)
	type result struct {
		failed   int
		rejected uint64
		left     int
		err      bool // kept in the entry
	}
	tests := []struct {
		description string
		addr        netip.Addr
		payload     int // of the echo request: a nonce from 8 bytes up
		quoted      bool
		nonce       uint64
		expected    result
	}{
		{"positive: the quoted nonce is right", v4, 56, true, replyNonce, result{1, 0, 0, true}},
		{"positive: ipv6, the quoted nonce is right", v6, 56, true, replyNonce, result{1, 0, 0, true}},
		{"negative: the quoted nonce is wrong", v4, 56, true, replyNonce ^ 1, result{0, 1, 1, false}},
		{"negative: the quoted nonce is zero", v4, 56, true, 0, result{0, 1, 1, false}},
		{"negative: ipv6, the quoted nonce is wrong", v6, 56, true, replyNonce ^ 1, result{0, 1, 1, false}},
		{"boundary: ipv4, only the header is quoted: kept as a hint", v4, 56, false, 0, result{0, 0, 1, true}},
		{"negative: ipv6, only the header is quoted", v6, 56, false, 0, result{0, 1, 1, false}},
		{"boundary: 8-byte payload, only the header is quoted", v4, 8, false, 0, result{0, 0, 1, true}},
		{"corner: the request had no nonce, whatever is quoted", v4, 0, true, 12345, result{1, 0, 0, true}},
		{"corner: the request had no nonce, header quoted", v4, 7, false, 0, result{1, 0, 0, true}},
		{"corner: ipv6, the request had no nonce, header quoted", v6, 7, false, 0, result{1, 0, 0, true}},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			e, arm := replyEngine(t, tc.addr, 7, tc.payload, false)
			arm()
			p, _ := e.shards[0].queue.get(tc.addr, 7)
			e.handleICMPError(e.shards[0], icmpErrorEvent{
				dst: tc.addr, seq: 7, hasSeq: true, nonce: tc.nonce, hasNonce: tc.quoted,
				err: ICMPError{Kind: Unreachable},
			})
			got := result{failed: len(p.sink.results), rejected: e.RejectedReplies(), left: e.shards[0].queue.len(), err: p.icmpErr != nil && p.icmpErr.Kind == Unreachable}
			if got != tc.expected {
				t.Errorf("%+v, want %+v", got, tc.expected)
			}
		})
	}
}

// TestPingUnverifiedICMPError runs a Ping with a nonce and feeds it ICMP errors
// 100 ms in. One that quotes the nonce fails the packet at once. One that
// quotes only the header cannot be checked: the Ping waits on, a reply still
// counts, and the error is reported only if the packet times out.
func TestPingUnverifiedICMPError(t *testing.T) {
	const (
		timeout = time.Second
		at      = 100 * time.Millisecond
	)
	type result struct {
		successes, failures, errors int
		kind                        ICMPErrorKind
		took                        time.Duration
	}
	type packet struct {
		addr  netip.Addr
		seq   sequence
		nonce uint64
	}
	icmpErr := func(e *Engine, p packet, quoted bool, kind ICMPErrorKind) {
		e.handleICMPError(e.shards[0], icmpErrorEvent{dst: p.addr, seq: p.seq, hasSeq: true, nonce: p.nonce, hasNonce: quoted, err: ICMPError{Kind: kind}})
	}
	reply := func(e *Engine, p packet) {
		b := matchingReply(proto4, p.seq, 56)
		binary.BigEndian.PutUint64(b[echoHeaderLen:], p.nonce)
		e.handleReply(e.shards[0], b, -1, &net.UDPAddr{IP: net.IP(p.addr.AsSlice())}, time.Now(), proto4, 0)
	}
	tests := []struct {
		description string
		addr        string
		inject      func(e *Engine, p packet)
		expected    result
	}{
		{
			description: "positive: an error with the nonce fails the packet at once",
			addr:        "192.0.2.1",
			inject:      func(e *Engine, p packet) { icmpErr(e, p, true, Unreachable) },
			expected:    result{0, 1, 1, Unreachable, at},
		},
		{
			description: "boundary: an error with the header only is reported at the timeout",
			addr:        "192.0.2.1",
			inject:      func(e *Engine, p packet) { icmpErr(e, p, false, Unreachable) },
			expected:    result{0, 1, 1, Unreachable, timeout},
		},
		{
			description: "negative: a reply after an error with the header only still counts",
			addr:        "192.0.2.1",
			inject:      func(e *Engine, p packet) { icmpErr(e, p, false, Unreachable); reply(e, p) },
			expected:    result{1, 0, 0, 0, at},
		},
		{
			description: "corner: of two errors with the header only, the first is reported",
			addr:        "192.0.2.1",
			inject:      func(e *Engine, p packet) { icmpErr(e, p, false, TimeExceeded); icmpErr(e, p, false, Unreachable) },
			expected:    result{0, 1, 1, TimeExceeded, timeout},
		},
		{
			description: "corner: an error with the nonce after one without fails the packet at once",
			addr:        "192.0.2.1",
			inject:      func(e *Engine, p packet) { icmpErr(e, p, false, TimeExceeded); icmpErr(e, p, true, Unreachable) },
			expected:    result{0, 1, 1, Unreachable, at},
		},
		{
			description: "negative: an error with a wrong nonce is ignored: plain timeout",
			addr:        "192.0.2.1",
			inject:      func(e *Engine, p packet) { p.nonce ^= 1; icmpErr(e, p, true, Unreachable) },
			expected:    result{0, 1, 0, 0, timeout},
		},
		{
			description: "negative: ipv6 error with the header only is ignored: plain timeout",
			addr:        "2001:db8::1",
			inject:      func(e *Engine, p packet) { icmpErr(e, p, false, Unreachable) },
			expected:    result{0, 1, 0, 0, timeout},
		},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				e, err := New(WithFakeSuccess(true), WithTimeout(timeout))
				if err != nil {
					t.Fatalf("New: %v", err)
				}
				// Never respond: the packet times out unless something is injected.
				e.responder = func(netip.Addr, int) (time.Duration, bool) { return 0, false }
				ctx := context.Background()
				if err := e.Start(ctx); err != nil {
					t.Fatalf("Start: %v", err)
				}
				defer func() { _ = e.Close() }()

				target := netip.MustParseAddr(tc.addr)
				seq := sequence(e.seqNext.Load()) //nolint:gosec // wrap is intended
				done := make(chan Result, 1)
				go func() {
					r, err := e.Ping(ctx, target, 1, 0, PayloadSize(56))
					if err != nil {
						t.Errorf("Ping: %v", err)
					}
					done <- r
				}()
				time.Sleep(at)
				synctest.Wait() // the Ping waits for its packet
				e.shards[0].mu.Lock()
				p, ok := e.shards[0].queue.get(target, seq)
				e.shards[0].mu.Unlock()
				if !ok || !p.hasNonce {
					t.Fatalf("no outstanding packet with a nonce (found: %t)", ok)
				}
				tc.inject(e, packet{target, seq, p.nonce})

				r := <-done
				got := result{successes: r.Successes, failures: r.Failures, errors: len(r.ICMPErrors), took: r.Duration}
				if len(r.ICMPErrors) > 0 {
					got.kind = r.ICMPErrors[0].Kind
				}
				if got != tc.expected {
					t.Errorf("%+v, want %+v", got, tc.expected)
				}
			})
		})
	}
}

// TestPingIgnoresForgedReply runs a Ping and feeds it datagrams with the right
// address and sequence number. Only a real reply may end it.
func TestPingIgnoresForgedReply(t *testing.T) {
	target := netip.MustParseAddr("192.0.2.1")
	peer := &net.UDPAddr{IP: net.IP(target.AsSlice())}
	const timeout = time.Second

	// edit returns a copy of the real reply after f changed it.
	edit := func(good []byte, f func(b []byte) []byte) []byte { return f(bytes.Clone(good)) }
	type result struct {
		successes, failures int
		rejected            uint64
	}
	tests := []struct {
		description string
		inject      func(good []byte) [][]byte
		expected    result
	}{
		{
			description: "positive: the real reply",
			inject:      func(good []byte) [][]byte { return [][]byte{good} },
			expected:    result{1, 0, 0},
		},
		{
			description: "negative: an echo request with the sequence and nonce, then nothing",
			inject: func(good []byte) [][]byte {
				return [][]byte{edit(good, func(b []byte) []byte { b[0] = icmpTypeEchoRequest4; return b })}
			},
			expected: result{0, 1, 1},
		},
		{
			description: "negative: a forged reply with the sequence but not the nonce, then the real reply",
			inject: func(good []byte) [][]byte {
				return [][]byte{edit(good, func(b []byte) []byte { b[echoHeaderLen] ^= 1; return b }), good}
			},
			expected: result{1, 0, 1},
		},
		{
			description: "negative: a bare reply with the sequence, then nothing",
			inject:      func(good []byte) [][]byte { return [][]byte{good[:echoHeaderLen]} },
			expected:    result{0, 1, 1},
		},
		{
			description: "negative: wrong code, then wrong length, then the real reply",
			inject: func(good []byte) [][]byte {
				return [][]byte{
					edit(good, func(b []byte) []byte { b[1] = 3; return b }),
					edit(good, func(b []byte) []byte { return append(b, 0) }),
					good,
				}
			},
			expected: result{1, 0, 2},
		},
		{
			description: "corner: another sequence is not this ping's, and is not counted",
			inject: func(good []byte) [][]byte {
				return [][]byte{edit(good, func(b []byte) []byte { b[7]++; return b })}
			},
			expected: result{0, 1, 0},
		},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				e, err := New(WithFakeSuccess(true), WithTimeout(timeout))
				if err != nil {
					t.Fatalf("New: %v", err)
				}
				// Never respond: the packet times out unless a reply is injected.
				e.responder = func(netip.Addr, int) (time.Duration, bool) { return 0, false }
				ctx := context.Background()
				if err := e.Start(ctx); err != nil {
					t.Fatalf("Start: %v", err)
				}
				defer func() { _ = e.Close() }()

				seq := sequence(e.seqNext.Load()) //nolint:gosec // wrap is intended
				done := make(chan Result, 1)
				go func() {
					r, err := e.Ping(ctx, target, 1, 0)
					if err != nil {
						t.Errorf("Ping: %v", err)
					}
					done <- r
				}()
				synctest.Wait() // the Ping waits for its packet
				e.shards[0].mu.Lock()
				p, ok := e.shards[0].queue.get(target, seq)
				e.shards[0].mu.Unlock()
				if !ok || !p.hasNonce {
					t.Fatalf("pending = %v with nonce %v, want a ping with a nonce by default", ok, ok && p.hasNonce)
				}
				good := matchingReply(proto4, seq, DefaultPayloadSize)
				binary.BigEndian.PutUint64(good[echoHeaderLen:], p.nonce)
				for _, b := range tc.inject(good) {
					e.handleReply(e.shards[0], b, -1, peer, time.Now(), proto4, 0)
				}
				r := <-done
				if got := (result{r.Successes, r.Failures, e.RejectedReplies()}); got != tc.expected {
					t.Errorf("%+v, want %+v", got, tc.expected)
				}
			})
		})
	}
}

// TestUnpredictableStart checks that engines do not start from the same
// sequence number or draw the same nonces.
func TestUnpredictableStart(t *testing.T) {
	const engines = 16
	tests := []struct {
		description string
		value       func(e *Engine) uint64
		expected    int // distinct values at least
	}{
		// 16 engines share a 16-bit start with probability about 1/550; all
		// but a few being equal means the start is not random.
		{"positive: first sequence numbers differ", func(e *Engine) uint64 { return uint64(sequence(e.seqNext.Load())) }, engines - 2}, //nolint:gosec // wrap is intended
		{"positive: first nonces differ", func(e *Engine) uint64 { return e.shards[0].nonces.Uint64() }, engines},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			seen := make(map[uint64]bool)
			for range engines {
				e, err := New()
				if err != nil {
					t.Fatalf("New: %v", err)
				}
				seen[tc.value(e)] = true
			}
			if len(seen) < tc.expected {
				t.Errorf("%d distinct values from %d engines, want at least %d", len(seen), engines, tc.expected)
			}
		})
	}
}

// TestSendPacketNonce checks which echo requests get a nonce, and that two
// packets do not get the same one.
func TestSendPacketNonce(t *testing.T) {
	addr := netip.MustParseAddr("192.0.2.1")
	tests := []struct {
		description string
		payload     int
		expected    bool
	}{
		{"negative: no payload", 0, false},
		{"boundary: 7-byte payload", 7, false},
		{"boundary: 8-byte payload", 8, true},
		{"positive: 56-byte payload", 56, true},
		{"boundary: the largest payload", maxPayloadSize, true},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			e := sendEngine(t)
			ps := pingSend{
				addr: addr, shard: e.shardFor(addr), proto: proto4, timeout: time.Hour,
				pkt:  newEchoPacket(1, proto4, tc.payload),
				wire: uint16(echoHeaderLen + tc.payload), //nolint:gosec // <= 65508
			}
			p := &ps.pending
			var nonces [2]uint64
			for i := range nonces {
				if st, _, err := e.sendPacket(&ps, i, true); st != sendOK || err != nil {
					t.Fatalf("sendPacket = %v, %v", st, err)
				}
				if p.hasNonce != tc.expected {
					t.Errorf("packet %d: hasNonce = %t, want %t", i, p.hasNonce, tc.expected)
				}
				if int(p.wire) != echoHeaderLen+tc.payload {
					t.Errorf("packet %d: wire = %d, want %d", i, p.wire, echoHeaderLen+tc.payload)
				}
				nonces[i] = p.nonce
				e.shards[0].mu.Lock()
				e.shards[0].queue.removeEntry(p)
				e.shards[0].mu.Unlock()
			}
			if tc.expected && nonces[0] == nonces[1] {
				t.Errorf("both packets have nonce %#x", nonces[0])
			}
		})
	}
}

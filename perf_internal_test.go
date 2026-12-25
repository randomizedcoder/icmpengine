package icmpengine

// Performance contracts of the per-packet path: what must not allocate, the
// reply peer conversion, and fuzz targets that compare the fast paths with
// simple reference implementations.

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/icmp"
)

// TestPeerAddr converts the net.Addr a socket read returns into the
// netip.Addr the engine keys its outstanding pings by.
func TestPeerAddr(t *testing.T) {
	type want struct {
		addr string // "" = conversion must fail
	}
	var nilUDP *net.UDPAddr
	tests := []struct {
		description string
		peer        net.Addr
		expected    want
	}{
		{"positive: IPv4 UDPAddr, 4-byte IP", &net.UDPAddr{IP: net.IP{192, 0, 2, 1}}, want{"192.0.2.1"}},
		{"positive: IPv4 UDPAddr, 16-byte IP is unmapped", &net.UDPAddr{IP: net.ParseIP("192.0.2.1")}, want{"192.0.2.1"}},
		{"positive: IPv6 UDPAddr", &net.UDPAddr{IP: net.ParseIP("2001:db8::1")}, want{"2001:db8::1"}},
		{"positive: IPv6 link-local keeps its zone", &net.UDPAddr{IP: net.ParseIP("fe80::1"), Zone: "eth0"}, want{"fe80::1%eth0"}},
		{"positive: IPAddr", &net.IPAddr{IP: net.IP{198, 51, 100, 7}}, want{"198.51.100.7"}},
		{"positive: other net.Addr goes through its string", &net.TCPAddr{IP: net.IP{203, 0, 113, 9}, Port: 7}, want{"203.0.113.9"}},
		{"positive: other net.Addr, bracketed IPv6", &net.TCPAddr{IP: net.ParseIP("2001:db8::2"), Port: 7}, want{"2001:db8::2"}},
		{"boundary: the port is ignored", &net.UDPAddr{IP: net.IP{192, 0, 2, 1}, Port: 65535}, want{"192.0.2.1"}},
		{"boundary: unspecified IPv4", &net.UDPAddr{IP: net.IP{0, 0, 0, 0}}, want{"0.0.0.0"}},
		{"boundary: unspecified IPv6", &net.UDPAddr{IP: net.IPv6unspecified}, want{"::"}},
		{"corner: a zone on an IPv4 address is dropped", &net.UDPAddr{IP: net.IP{192, 0, 2, 1}, Zone: "eth0"}, want{"192.0.2.1"}},
		{"negative: nil interface", nil, want{""}},
		{"negative: nil *UDPAddr", nilUDP, want{""}},
		{"negative: empty IP", &net.UDPAddr{}, want{""}},
		{"negative: 5-byte IP", &net.UDPAddr{IP: net.IP{1, 2, 3, 4, 5}}, want{""}},
		{"negative: unparseable string form", &net.UnixAddr{Name: "/run/x.sock", Net: "unix"}, want{""}},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			got, ok := peerAddr(tc.peer)
			if tc.expected.addr == "" {
				if ok {
					t.Fatalf("peerAddr = %v, true; want failure", got)
				}
				return
			}
			if want := netip.MustParseAddr(tc.expected.addr); !ok || got != want {
				t.Fatalf("peerAddr = %v, %t; want %v, true", got, ok, want)
			}
		})
	}
}

// replyNonce is the nonce of the pings replyEngine queues.
const replyNonce = 0x0102_0304_0506_0708

// matchingReply builds the echo reply to a request with the given sequence and
// payload size, carrying replyNonce if the payload has room.
func matchingReply(proto protocol, seq sequence, payload int) []byte {
	typ := uint8(icmpTypeEchoReply6)
	if proto == proto4 {
		typ = icmpTypeEchoReply4
	}
	b := makeEchoReplyBytes(typ, 0, 0, 0xabcd, uint16(seq), payload)
	data := b[echoHeaderLen:]
	for i := range data {
		data[i] = byte(i)
	}
	if payload >= nonceLen {
		binary.BigEndian.PutUint64(data, replyNonce)
	}
	return b
}

// replyEngine returns an engine set up for handleReply: arm queues one
// outstanding ping to addr with the given payload size (and takes the previous
// reply, which must have been accepted), so that every handleReply call finds
// its ping. With resident, the address also keeps a second outstanding ping,
// as it does in the middle of a multi-packet Ping.
func replyEngine(t testing.TB, addr netip.Addr, seq sequence, payload int, resident bool, opts ...Option) (e *Engine, arm func()) {
	t.Helper()
	e, err := New(opts...)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	sink := newPingSink()
	send, expiry := time.Unix(1_700_000_000, 0), time.Unix(1_700_000_001, 0)
	entry := func(seq sequence) *pending {
		return &pending{
			addr: addr, seq: seq, send: send, expiry: expiry, sink: &sink,
			wire: uint16(echoHeaderLen + payload), nonce: replyNonce, hasNonce: payload >= nonceLen, //nolint:gosec // small
		}
	}
	if resident {
		pushOver(e.shards[0].queue, entry(seq+1))
	}
	p := entry(seq)
	armed := false
	return e, func() {
		select {
		case <-sink.results:
		default:
			if armed {
				t.Fatal("the reply to the previous ping was not accepted")
			}
		}
		armed = true
		// Not pushOver: BenchmarkHandleReply times this.
		if !e.shards[0].queue.tryPush(p) {
			t.Fatal("the entry of the previous ping is still there")
		}
	}
}

// TestHotPathAllocs pins the heap allocations of the per-packet code. A row
// that starts to allocate is a regression on every reply the engine handles.
func TestHotPathAllocs(t *testing.T) {
	if IsRaceEnabled {
		t.Skip("allocation counts differ under the race detector")
	}
	var (
		reply   = matchingReply(proto4, 7, 56)
		v4      = netip.MustParseAddr("192.0.2.1")
		peer4   = &net.UDPAddr{IP: net.IP{192, 0, 2, 1}}
		peer4in = &net.UDPAddr{IP: net.ParseIP("192.0.2.1")}
		peer6   = &net.UDPAddr{IP: net.ParseIP("2001:db8::1")}
		peer6z  = &net.UDPAddr{IP: net.ParseIP("fe80::1"), Zone: "eth0"}
		now     = time.Unix(1_700_000_000, 0)
		sinkSeq sequence
		sinkOK  bool
	)
	mid, armMid := replyEngine(t, v4, 7, 56, true)
	last, armLast := replyEngine(t, v4, 7, 56, false)
	// Nothing is armed on these two, so every reply and error is unknown.
	idle, _ := replyEngine(t, v4, 7, 56, false)
	debugLog := slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelDebug}))
	idleDebug, _ := replyEngine(t, v4, 7, 56, false, WithLogger(debugLog))
	unknown := icmpErrorEvent{dst: v4, seq: 99, hasSeq: true, err: ICMPError{Kind: Unreachable}}

	pkt4 := newEchoPacket(1234, proto4, 56)
	pkt6 := newEchoPacket(1234, proto6, 56)
	var sinkLen int

	sender := sendEngine(t)
	ps := pingSend{addr: v4, shard: sender.shardFor(v4), proto: proto4, timeout: time.Hour}

	shardedEngine, sharded := sendEngine(t, WithSockets(4), WithFakeSuccess(true)), newBenchPing(v4)
	sharded.roundTrip(t, shardedEngine) // the address's sequence map
	autoEngine, moving := sendEngine(t, WithAutoSockets(4), WithFakeSuccess(true)), newBenchPing(v4)
	moving.ps.sockets = 1
	moving.roundTrip(t, autoEngine)
	// A real socket where that is allowed; else a look that finds nothing.
	gauges := bufferGauges{{read: func() (bufferState, bool) { return bufferState{}, false }}}
	if sock, err := icmp.ListenPacket("udp4", "0.0.0.0"); err == nil {
		t.Cleanup(func() { _ = sock.Close() })
		gauges[0].read = socketBufferReader(sock, proto4)
	}

	var pace sleepTimer
	pace.sleepOrWake(context.Background(), time.Nanosecond, nil) // makes the timer
	defer pace.stop()

	tests := []struct {
		description string
		setup       func() // runs before every call and is measured with it
		fn          func()
		expected    float64 // allocations per call
		orMore      bool    // expected is a lower bound
	}{
		{
			description: "positive: parseEchoReply of a full reply",
			fn:          func() { r, ok := parseEchoReply(reply); sinkSeq, sinkOK = sequence(r.Seq), ok },
		},
		{
			description: "boundary: parseEchoReply of exactly 8 bytes",
			fn:          func() { r, ok := parseEchoReply(reply[:8]); sinkSeq, sinkOK = sequence(r.Seq), ok },
		},
		{
			description: "negative: parseEchoReply of a short reply",
			fn:          func() { _, sinkOK = parseEchoReply(reply[:7]) },
		},
		{
			description: "positive: ParseICMPEchoReply, result used locally",
			fn: func() {
				r, err := ParseICMPEchoReply(reply)
				sinkSeq, sinkOK = sequence(r.Seq), err == nil
			},
		},
		{
			description: "positive: peerAddr of an IPv4 UDPAddr",
			fn:          func() { _, sinkOK = peerAddr(peer4) },
		},
		{
			description: "positive: peerAddr of an IPv4-mapped UDPAddr",
			fn:          func() { _, sinkOK = peerAddr(peer4in) },
		},
		{
			description: "positive: peerAddr of an IPv6 UDPAddr",
			fn:          func() { _, sinkOK = peerAddr(peer6) },
		},
		{
			description: "corner: peerAddr of a zoned IPv6 UDPAddr",
			fn:          func() { _, sinkOK = peerAddr(peer6z) },
		},
		{
			// The setup (a queue push and a channel receive) is measured too.
			description: "positive: handleReply, another ping to the address outstanding",
			setup:       armMid,
			fn:          func() { mid.handleReply(mid.shards[0], reply, 64, peer4, now, proto4, 0) },
		},
		{
			// Every packet of a Ping whose interval exceeds the round-trip
			// time is this case. It cost 2 allocations while the trackers
			// dropped an address's sequence map whenever it emptied.
			description: "corner: handleReply for the address's only outstanding ping",
			setup:       armLast,
			fn:          func() { last.handleReply(last.shards[0], reply, 64, peer4, now, proto4, 0) },
		},
		{
			description: "negative: handleReply for an unknown sequence, debug logging off",
			fn:          func() { idle.handleReply(idle.shards[0], reply, 64, peer4, now, proto4, 0) },
		},
		{
			description: "negative: handleReply with a short buffer, debug logging off",
			fn:          func() { idle.handleReply(idle.shards[0], reply[:7], 64, peer4, now, proto4, 0) },
		},
		{
			description: "negative: handleICMPError for an unknown ping, debug logging off",
			fn:          func() { idle.handleICMPError(idle.shards[0], unknown) },
		},
		{
			// What the debugOn guard saves: the log call's arguments.
			description: "corner: handleReply for an unknown sequence, debug logging on",
			fn:          func() { idleDebug.handleReply(idleDebug.shards[0], reply, 64, peer4, now, proto4, 0) },
			expected:    1,
			orMore:      true,
		},
		{
			description: "positive: echoPacket.wire, IPv4 with a 56-byte payload and nonce",
			fn:          func() { sinkLen = len(pkt4.wire(7, 0x0102030405060708)) },
		},
		{
			description: "positive: echoPacket.wire, IPv6",
			fn:          func() { sinkLen = len(pkt6.wire(7, 0x0102030405060708)) },
		},
		{
			// drop: the entry is registered but nothing is written.
			description: "positive: sendPacket registers a packet, then it is removed",
			fn: func() {
				_, _, _ = sender.sendPacket(&ps, 0, true)
				sender.shards[0].mu.Lock()
				removeKey(sender.shards[0].queue, v4, 0)
				sender.shards[0].mu.Unlock()
			},
		},
		{
			description: "positive: 4 shards: sendPacket registers a packet, then handleBatch takes its reply",
			fn:          func() { sharded.roundTrip(t, shardedEngine) },
		},
		{
			description: "positive: adaptive sockets: the same, after a look at their number",
			fn:          func() { autoEngine.followSockets(&moving.ps); moving.roundTrip(t, autoEngine) },
		},
		{
			description: "positive: the governor's sample and decision",
			fn: func() {
				sinkOK = autoEngine.policy.next(autoEngine.samplePressure(governorTick)) == 1
			},
		},
		{
			description: "positive: the governor's look at the receive buffers",
			fn: func() {
				sinkOK = autoEngine.policy.looked(gauges.look(1), 1) == 1
			},
		},
		{
			description: "boundary: sleepTimer wait of 0",
			fn:          func() { sinkOK = pace.sleepOrWake(context.Background(), 0, nil) == sleepDone },
		},
		{
			description: "positive: sleepTimer reused for another wait",
			fn:          func() { sinkOK = pace.sleepOrWake(context.Background(), time.Nanosecond, nil) == sleepDone },
		},
		{
			description: "boundary: read-deadline multiplier at each threshold",
			fn: func() {
				for _, n := range []int{0, tiarLow, tiarMedium, tiarHigh} {
					sinkOK = timeoutsInARowCalculator(n) > 0
				}
			},
		},
		{
			description: "boundary: read-error backoff at its cap",
			fn:          func() { sinkOK = readErrBackoff(64, time.Second) > 0 },
		},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			got := testing.AllocsPerRun(200, func() {
				if tc.setup != nil {
					tc.setup()
				}
				tc.fn()
			})
			if got != tc.expected && (!tc.orMore || got < tc.expected) {
				t.Errorf("%.1f allocations per call, want %.1f (or more: %t)", got, tc.expected, tc.orMore)
			}
		})
	}
	_, _, _ = sinkSeq, sinkOK, sinkLen
}

// TestTrackerSteadyStateAllocs pins the allocations of one push + remove of
// an existing pending on a warm tracker, per backend: the queue work every
// echo request and reply costs. "second" rows add to an address that keeps
// another entry; "only" rows are an address's sole entry, as when a Ping's
// interval exceeds the round-trip time.
func TestTrackerSteadyStateAllocs(t *testing.T) {
	if IsRaceEnabled {
		t.Skip("allocation counts differ under the race detector")
	}
	tests := []struct {
		description string
		backend     Backend
		only        bool    // the measured entry is its address's only one
		expected    float64 // allocations per push + remove
	}{
		{"positive: binary heap, second entry", BackendHeap, false, 0},
		{"positive: 8-ary heap (the default), second entry", BackendDaryHeap, false, 0},
		{"positive: btree, second entry", BackendBTree, false, 0},
		{"positive: radix trie reuses its pruned trie path, second entry", BackendRadix, false, 0},
		{"positive: pairing heap reuses its node, second entry", BackendPairing, false, 0},
		{"positive: timing wheel reuses its node, second entry", BackendTimingWheel, false, 0},
		{"corner: binary heap, only entry", BackendHeap, true, 0},
		{"corner: 8-ary heap (the default), only entry", BackendDaryHeap, true, 0},
		{"corner: btree, only entry", BackendBTree, true, 0},
		{"corner: radix trie, only entry", BackendRadix, true, 0},
		{"corner: pairing heap, only entry", BackendPairing, true, 0},
		{"corner: timing wheel, only entry", BackendTimingWheel, true, 0},
	}
	base := time.Unix(1_700_000_000, 0)
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			q := newExpiryTracker(tc.backend)
			addrs := makeBenchAddrs(65)
			// A resident population, so the measured entry lands mid-structure.
			for i, a := range addrs[:64] {
				pushOver(q, &pending{addr: a, seq: 1, expiry: base.Add(time.Duration(i) * time.Millisecond)})
			}
			p := &pending{addr: addrs[0], seq: 2, expiry: base.Add(31500 * time.Microsecond)}
			if tc.only {
				p.addr = addrs[64]
			}
			got := testing.AllocsPerRun(200, func() {
				pushOver(q, p)
				removeKey(q, p.addr, p.seq)
			})
			if got != tc.expected {
				t.Errorf("%.1f allocations per push+remove, want %.1f", got, tc.expected)
			}
		})
	}
}

// refEcho marshals an echo request with x/net, the way the send path did
// before echoPacket. A payload with room for it starts with nonce.
func refEcho(tb testing.TB, id int, seq sequence, proto protocol, payloadSize int, nonce uint64) []byte {
	tb.Helper()
	m := buildICMPMessage(id, seq, proto, payloadSize)
	if payloadSize >= nonceLen {
		binary.BigEndian.PutUint64(m.Body.(*icmp.Echo).Data, nonce)
	}
	b, err := m.Marshal(nil)
	if err != nil {
		tb.Fatalf("reference marshal: %v", err)
	}
	return b
}

// testNonce is a nonce that differs from one sequence to the next and has no
// zero 16-bit word, so that a word left out of the checksum shows.
func testNonce(seq sequence) uint64 { return 0x9e37_79b9_7f4a_7c15 * (uint64(seq) | 1) }

// TestEchoPacket compares the in-place echo request with x/net's marshaller,
// one withSeq call per listed sequence on the same packet.
func TestEchoPacket(t *testing.T) {
	type want struct {
		length   int
		matches  bool // every packet equals the reference marshal
		verifies bool // the last packet's Internet checksum is valid
		csumZero bool // the last packet's checksum field is zero
	}
	tests := []struct {
		description string
		id          int
		proto       protocol
		payload     int
		seqs        []sequence
		flip        bool // corrupt the last payload byte before verifying
		expected    want
	}{
		{"positive: IPv4, no payload, seq 1", 0x1234, proto4, 0, []sequence{1}, false, want{8, true, true, false}},
		{"positive: IPv6, no payload, seq 1: checksum left to the kernel", 0x1234, proto6, 0, []sequence{1}, false, want{8, true, false, true}},
		{"positive: IPv4, 56-byte payload", 0x1234, proto4, 56, []sequence{1}, false, want{64, true, true, false}},
		{"positive: IPv6, 56-byte payload", 0x1234, proto6, 56, []sequence{1}, false, want{64, true, false, true}},
		{"boundary: seq 0", 0x1234, proto4, 56, []sequence{0}, false, want{64, true, true, false}},
		{"boundary: seq 65535", 0x1234, proto4, 56, []sequence{65535}, false, want{64, true, true, false}},
		{"boundary: 1-byte payload, an odd length to sum", 0x1234, proto4, 1, []sequence{1}, false, want{9, true, true, false}},
		{"boundary: 7-byte payload, one short of a nonce", 0x1234, proto4, 7, []sequence{1}, false, want{15, true, true, false}},
		{"boundary: 8-byte payload, all of it the nonce", 0x1234, proto4, 8, []sequence{1}, false, want{16, true, true, false}},
		{"boundary: 9-byte payload, a nonce and one pattern byte", 0x1234, proto4, 9, []sequence{1}, false, want{17, true, true, false}},
		{"positive: IPv6, 8-byte payload", 0x1234, proto6, 8, []sequence{1}, false, want{16, true, false, true}},
		{"corner: one packet reused with another nonce each time", 0x1234, proto4, 8, []sequence{7, 8, 7, 0, 65535}, false, want{16, true, true, false}},
		{"boundary: the largest payload", 0x1234, proto4, maxPayloadSize, []sequence{1}, false, want{8 + maxPayloadSize, true, true, false}},
		{"boundary: id 0", 0, proto4, 56, []sequence{1}, false, want{64, true, true, false}},
		{"boundary: id 65535", 65535, proto4, 56, []sequence{1}, false, want{64, true, true, false}},
		{"corner: an id above 16 bits is truncated, as x/net does", 0x1_0007, proto4, 0, []sequence{1}, false, want{8, true, true, false}},
		{"corner: 257-byte payload, the pattern wraps past 0xff", 0x1234, proto4, 257, []sequence{1}, false, want{265, true, true, false}},
		{"corner: one packet reused for seq 7, 8, then 7 again", 0x1234, proto4, 56, []sequence{7, 8, 7}, false, want{64, true, true, false}},
		{"corner: every field 0xff sums to a carry", 0xffff, proto4, 0, []sequence{0xffff}, false, want{8, true, true, false}},
		{"negative: a corrupted payload byte fails the checksum", 0x1234, proto4, 56, []sequence{1}, true, want{64, true, false, false}},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			pkt := newEchoPacket(tc.id, tc.proto, tc.payload)
			got := want{matches: true}
			var b []byte
			for _, seq := range tc.seqs {
				b = pkt.wire(seq, testNonce(seq))
				if !bytes.Equal(b, refEcho(t, tc.id, seq, tc.proto, tc.payload, testNonce(seq))) {
					got.matches = false
				}
			}
			if tc.flip {
				b[len(b)-1] ^= 0x01
			}
			got.length = len(b)
			got.verifies = foldSum(onesSum(b)) == 0xffff
			got.csumZero = b[2] == 0 && b[3] == 0
			if got != tc.expected {
				t.Errorf("got %+v, want %+v", got, tc.expected)
			}
		})
	}
}

// FuzzEchoPacket compares the in-place echo request with x/net's marshaller
// for any identifier, sequence and payload size, and checks that reusing the
// packet for the next sequence leaves nothing of the previous one behind.
func FuzzEchoPacket(f *testing.F) {
	f.Add(uint16(0x1234), uint16(1), uint16(0), false, uint64(0))
	f.Add(uint16(0x1234), uint16(1), uint16(0), true, uint64(1))
	f.Add(uint16(0x1234), uint16(0), uint16(56), false, uint64(0))
	f.Add(uint16(0), uint16(65535), uint16(1), false, uint64(1)<<63)
	f.Add(uint16(65535), uint16(65535), uint16(257), false, ^uint64(0))
	f.Add(uint16(7), uint16(7), uint16(65535), true, uint64(0x0102030405060708))
	f.Add(uint16(7), uint16(7), uint16(8), false, ^uint64(0))
	f.Add(uint16(7), uint16(7), uint16(7), false, ^uint64(0))

	f.Fuzz(func(t *testing.T, id, seq, payloadSize uint16, v6 bool, nonce uint64) {
		proto, n := proto4, min(int(payloadSize), maxPayloadSize)
		if v6 {
			proto = proto6
		}
		pkt := newEchoPacket(int(id), proto, n)
		for _, s := range []sequence{sequence(seq), sequence(seq) + 1} {
			nonce += uint64(s) // another nonce for the second packet
			got, want := pkt.wire(s, nonce), refEcho(t, int(id), s, proto, n, nonce)
			if !bytes.Equal(got, want) {
				t.Fatalf("id %d seq %d payload %d v6 %t: header % x, reference % x", id, s, n, v6, got[:8], want[:8])
			}
		}
	})
}

// FuzzParseEchoReplyDifferential compares the hand-written header decoder
// with encoding/binary's reflection-based one, which it replaced.
func FuzzParseEchoReplyDifferential(f *testing.F) {
	f.Add(makeEchoReplyBytes(0, 0, 0xf7ff, 0xabcd, 0x0007, 0))
	f.Add(makeEchoReplyBytes(129, 0, 0x1234, 0x00ff, 0xffff, 56))
	f.Add([]byte{})
	f.Add([]byte{0, 0, 0, 0, 0, 0, 0})

	f.Fuzz(func(t *testing.T, b []byte) {
		got, ok := parseEchoReply(b)
		var want ICMPEchoReply
		werr := binary.Read(bytes.NewReader(b), binary.BigEndian, &want)
		if ok != (werr == nil) {
			t.Fatalf("%d bytes: ok = %t, reference err = %v", len(b), ok, werr)
		}
		if ok && got != want {
			t.Fatalf("got %+v, reference %+v", got, want)
		}
		pub, err := ParseICMPEchoReply(b)
		if (err == nil) != ok || (ok && *pub != got) {
			t.Fatalf("ParseICMPEchoReply = %+v, %v; parseEchoReply = %+v, %t", pub, err, got, ok)
		}
	})
}

// FuzzPeerAddr compares the direct UDPAddr conversion with the string route
// it replaced: wherever the string route yields an address, the direct one
// must yield the same.
func FuzzPeerAddr(f *testing.F) {
	f.Add([]byte{192, 0, 2, 1}, "")
	f.Add([]byte(net.ParseIP("192.0.2.1")), "")
	f.Add([]byte(net.ParseIP("2001:db8::1")), "")
	f.Add([]byte(net.ParseIP("fe80::1")), "eth0")
	f.Add([]byte{}, "")
	f.Add([]byte{1, 2, 3, 4, 5}, "x")

	f.Fuzz(func(t *testing.T, ip []byte, zone string) {
		peer := &net.UDPAddr{IP: ip, Zone: zone, Port: 1}
		got, ok := peerAddr(peer)
		if len(ip) != net.IPv4len && len(ip) != net.IPv6len {
			if ok {
				t.Fatalf("%d-byte IP converted to %v", len(ip), got)
			}
			return
		}
		if !ok {
			t.Fatalf("%d-byte IP %v did not convert", len(ip), ip)
		}
		if got.Is4In6() {
			t.Fatalf("%v is still IPv4-mapped", got)
		}
		if want, wok := peerAddrString(peer.String()); wok && got != want {
			t.Fatalf("direct %v, string route %v (zone %q)", got, want, zone)
		}
	})
}

// trackerModel is the reference for FuzzExpiryTrackers: a map and a linear
// scan, with nothing in common with the backends.
type trackerModel map[trackerKey]time.Time

type trackerKey struct {
	addr netip.Addr
	seq  sequence
}

func (m trackerModel) min() (time.Time, bool) {
	var (
		best  time.Time
		found bool
	)
	for _, exp := range m {
		if !found || exp.Before(best) {
			best, found = exp, true
		}
	}
	return best, found
}

// FuzzExpiryTrackers drives every expiry backend and the reference model with
// one operation stream and requires them to agree after each step on the
// length, the soonest expiry and what remove returns. Each operation is four
// bytes: op, address, sequence, expiry. Expiries cover both sides of the first
// push (the timing wheel's base), ties, and all four wheel granularities.
func FuzzExpiryTrackers(f *testing.F) {
	f.Add([]byte{0, 0, 0, 10, 0, 0, 1, 5, 2, 0, 0, 0, 0, 1, 0, 200})
	f.Add([]byte{0, 1, 1, 0x80, 0, 1, 1, 0x7f, 1, 1, 1, 0, 3, 1, 0, 0})
	f.Add([]byte{0, 2, 3, 0xff, 0, 2, 3, 0x01, 0, 2, 3, 0xff, 2, 2, 0, 0})
	f.Add([]byte{})

	units := [...]time.Duration{time.Nanosecond, time.Microsecond, time.Millisecond, time.Second, 1000 * time.Second}
	base := time.Unix(1_700_000_000, 0)

	f.Fuzz(func(t *testing.T, ops []byte) {
		model := trackerModel{}
		trackers := make([]expiryTracker, len(trackerBackends))
		for i, b := range trackerBackends {
			trackers[i] = newExpiryTracker(b)
		}
		for step := 0; step+4 <= len(ops); step += 4 {
			op, a, s, x := ops[step], ops[step+1], ops[step+2], ops[step+3]
			addr := netip.AddrFrom4([4]byte{10, 0, 0, a % 5})
			seq := sequence(s % 8)
			key := trackerKey{addr, seq}
			switch op % 4 {
			case 0, 1: // push; a live key is overwritten
				// x: low 3 bits pick the unit, the rest a signed count of it.
				exp := base.Add(time.Duration(int8(x)>>3) * units[int(x&7)%len(units)])
				model[key] = exp
				for _, q := range trackers {
					pushOver(q, &pending{addr: addr, seq: seq, send: base, expiry: exp})
				}
			case 2: // remove
				want, wok := model[key]
				delete(model, key)
				for i, q := range trackers {
					p, ok := removeKey(q, addr, seq)
					if ok != wok || (ok && (!p.expiry.Equal(want) || p.addr != addr || p.seq != seq)) {
						t.Fatalf("step %d: %v remove(%v, %d) = %+v, %t; want expiry %v, %t",
							step/4, trackerBackends[i], addr, seq, p, ok, want, wok)
					}
				}
			case 3: // deleteAddr
				for k := range model {
					if k.addr == addr {
						delete(model, k)
					}
				}
				for _, q := range trackers {
					q.deleteAddr(addr)
				}
			}
			want, wok := model.min()
			for i, q := range trackers {
				if q.len() != len(model) {
					t.Fatalf("step %d: %v len = %d, want %d", step/4, trackerBackends[i], q.len(), len(model))
				}
				p, ok := q.peek()
				if ok != wok || (ok && !p.expiry.Equal(want)) {
					t.Fatalf("step %d: %v peek = %+v, %t; want expiry %v, %t",
						step/4, trackerBackends[i], p, ok, want, wok)
				}
			}
		}
	})
}

//go:build linux

package icmpengine

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// TestDecodeBatch checks how the messages of one recvmmsg are decoded: bytes,
// TTL / hop limit, kernel time and source address per slot.
func TestDecodeBatch(t *testing.T) {
	ne := binary.NativeEndian
	stamp := time.Unix(1_800_000_000, 5)
	tsMsg := func() []byte {
		d := make([]byte, 16)
		ne.PutUint64(d, uint64(stamp.Unix()))
		ne.PutUint64(d[8:], uint64(stamp.Nanosecond()))
		return cmsgBytes(unix.SOL_SOCKET, unix.SO_TIMESTAMPNS_NEW, d)
	}
	ttlMsg := func(v uint32) []byte {
		d := make([]byte, 4)
		ne.PutUint32(d, v)
		return cmsgBytes(unix.IPPROTO_IP, unix.IP_TTL, d)
	}
	// slot is what the kernel wrote into one slot.
	type slot struct {
		data    []byte
		n       uint32 // msg_len; 0 for len(data)
		family  uint16
		addr    string
		scope   uint32
		namelen uint32 // 0 for the family's size
		oob     []byte
	}
	type got struct {
		data   []byte
		hop    int
		kernel time.Time
		addr   netip.Addr
	}
	payload := func(n int) []byte { return bytes.Repeat([]byte{0xab}, n) }
	v4 := func(a string, oob ...[]byte) slot {
		return slot{data: payload(64), family: unix.AF_INET, addr: a, oob: bytes.Join(oob, nil)}
	}
	tests := []struct {
		description string
		slots       []slot
		expected    []got
	}{
		{"negative: no messages", nil, []got{}},
		{"positive: one IPv4 reply with TTL and timestamp",
			[]slot{v4("192.0.2.1", ttlMsg(57), tsMsg())},
			[]got{{payload(64), 57, stamp, netip.MustParseAddr("192.0.2.1")}}},
		{"positive: a full batch with mixed stamps",
			[]slot{v4("192.0.2.1", ttlMsg(57), tsMsg()), v4("192.0.2.2", ttlMsg(58)), v4("192.0.2.3", tsMsg()), v4("192.0.2.4")},
			[]got{
				{payload(64), 57, stamp, netip.MustParseAddr("192.0.2.1")},
				{payload(64), 58, time.Time{}, netip.MustParseAddr("192.0.2.2")},
				{payload(64), -1, stamp, netip.MustParseAddr("192.0.2.3")},
				{payload(64), -1, time.Time{}, netip.MustParseAddr("192.0.2.4")},
			}},
		{"boundary: a message longer than the buffer is cut to it",
			[]slot{{data: payload(receiveBufferMax), n: 300, family: unix.AF_INET, addr: "192.0.2.1"}},
			[]got{{payload(receiveBufferMax), -1, time.Time{}, netip.MustParseAddr("192.0.2.1")}}},
		{"corner: an IPv4-mapped source is unmapped",
			[]slot{{data: payload(8), family: unix.AF_INET6, addr: "::ffff:192.0.2.9"}},
			[]got{{payload(8), -1, time.Time{}, netip.MustParseAddr("192.0.2.9")}}},
		{"corner: a link-local source keeps its zone",
			[]slot{{data: payload(8), family: unix.AF_INET6, addr: "fe80::1", scope: 7}},
			[]got{{payload(8), -1, time.Time{}, netip.MustParseAddr("fe80::1%if7")}}},
		{"corner: an unusable source does not stop the rest",
			[]slot{{data: payload(8), family: unix.AF_UNIX}, {data: payload(8), family: unix.AF_INET, addr: "192.0.2.1", namelen: 4}, v4("192.0.2.2")},
			[]got{{payload(8), -1, time.Time{}, netip.Addr{}}, {payload(8), -1, time.Time{}, netip.Addr{}}, {payload(64), -1, time.Time{}, netip.MustParseAddr("192.0.2.2")}}},
	}
	// Names are cached, as rxState.zone does.
	zones := map[uint32]string{7: "if7"}
	zone := func(i uint32) string { return zones[i] }
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			b := newRxBatch(max(len(tc.slots), 1))
			for i, s := range tc.slots {
				copy(b.bufs[i*receiveBufferMax:], s.data)
				b.hdrs[i].n = s.n
				if s.n == 0 {
					b.hdrs[i].n = uint32(len(s.data))
				}
				copy(b.oob[i*rxOOBSize:], s.oob)
				b.hdrs[i].hdr.SetControllen(len(s.oob))
				sa := &b.names[i]
				sa.Family = s.family
				b.hdrs[i].hdr.Namelen = unix.SizeofSockaddrInet6
				switch s.family {
				case unix.AF_INET:
					sa4 := (*unix.RawSockaddrInet4)(unsafe.Pointer(sa)) // #nosec G103 -- a sockaddr buffer, read as its family says
					if s.addr != "" {
						sa4.Addr = netip.MustParseAddr(s.addr).As4()
					}
					b.hdrs[i].hdr.Namelen = unix.SizeofSockaddrInet4
				case unix.AF_INET6:
					sa.Addr = netip.MustParseAddr(s.addr).As16()
					sa.Scope_id = s.scope
				}
				if s.namelen != 0 {
					b.hdrs[i].hdr.Namelen = s.namelen
				}
			}
			b.n = len(tc.slots)
			msgs := decodeBatch(b, zone)
			if len(msgs) != len(tc.expected) {
				t.Fatalf("%d messages, want %d", len(msgs), len(tc.expected))
			}
			for i, m := range msgs {
				w := tc.expected[i]
				if !bytes.Equal(m.b, w.data) || m.meta.hopLimit != w.hop || !m.meta.kernel.Equal(w.kernel) || m.addr != w.addr {
					t.Errorf("message %d: got %d bytes, hop %d, kernel %v, addr %v; want %d bytes, hop %d, kernel %v, addr %v",
						i, len(m.b), m.meta.hopLimit, m.meta.kernel, m.addr, len(w.data), w.hop, w.kernel, w.addr)
				}
			}
			if n := testing.AllocsPerRun(50, func() { decodeBatch(b, zone) }); n != 0 {
				t.Errorf("decodeBatch allocates %v times, want 0", n)
			}
		})
	}
}

//go:build linux

package icmpengine

import (
	"encoding/binary"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// TestParseRxCmsgs checks the reply control-message parser: the TTL / hop
// limit and the kernel receive time, in any order, with unknown or malformed
// messages around them.
func TestParseRxCmsgs(t *testing.T) {
	ne := binary.NativeEndian
	stamp := time.Unix(1_800_000_000, 123_456_789)
	ts := func(typ int32, n int) []byte {
		d := make([]byte, n)
		if n >= 16 {
			ne.PutUint64(d, uint64(stamp.Unix()))
			ne.PutUint64(d[8:], uint64(stamp.Nanosecond()))
		}
		return cmsgBytes(unix.SOL_SOCKET, typ, d)
	}
	hop := func(level, typ int32, v uint32) []byte {
		d := make([]byte, 4)
		ne.PutUint32(d, v)
		return cmsgBytes(level, typ, d)
	}
	cat := func(bs ...[]byte) []byte {
		var out []byte
		for _, b := range bs {
			out = append(out, b...)
		}
		return out
	}
	ttl4 := hop(unix.IPPROTO_IP, unix.IP_TTL, 57)
	// A header claiming more bytes than the buffer holds.
	overrun := ts(unix.SO_TIMESTAMPNS_NEW, 16)[:unix.CmsgLen(8)]
	// A header whose length is shorter than a header.
	short := append([]byte(nil), ttl4...)
	if unix.SizeofCmsghdr == 16 {
		ne.PutUint64(short, 8)
	} else {
		ne.PutUint32(short, 8)
	}

	type want struct {
		hop    int
		kernel time.Time
	}
	tests := []struct {
		description string
		oob         []byte
		expected    want
	}{
		{"positive: IPv4 TTL then timestamp", cat(ttl4, ts(unix.SO_TIMESTAMPNS_OLD, 16)), want{57, stamp}},
		{"positive: IPv6 hop limit then timestamp", cat(hop(unix.IPPROTO_IPV6, unix.IPV6_HOPLIMIT, 63), ts(unix.SO_TIMESTAMPNS_OLD, 16)), want{63, stamp}},
		{"positive: timestamp only", ts(unix.SO_TIMESTAMPNS_OLD, 16), want{-1, stamp}},
		{"positive: TTL only (stamps off)", ttl4, want{57, time.Time{}}},
		{"positive: SO_TIMESTAMPNS_NEW type", cat(ts(unix.SO_TIMESTAMPNS_NEW, 16), ttl4), want{57, stamp}},
		{"negative: empty control data", nil, want{-1, time.Time{}}},
		{"negative: header length past the buffer", overrun, want{-1, time.Time{}}},
		{"negative: fewer bytes than a header", ttl4[:unix.SizeofCmsghdr-1], want{-1, time.Time{}}},
		{"boundary: timestamp payload 15 bytes", ts(unix.SO_TIMESTAMPNS_NEW, 15), want{-1, time.Time{}}},
		{"corner: unknown message before the timestamp", cat(hop(unix.SOL_SOCKET, unix.SO_MARK, 7), ts(unix.SO_TIMESTAMPNS_NEW, 16)), want{-1, stamp}},
		{"corner: a header shorter than a header ends the walk", cat(short, ts(unix.SO_TIMESTAMPNS_NEW, 16)), want{-1, time.Time{}}},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			h, k := parseRxCmsgs(tc.oob)
			if h != tc.expected.hop || !k.Equal(tc.expected.kernel) || k.IsZero() != tc.expected.kernel.IsZero() {
				t.Errorf("got hop %d, kernel %v; want hop %d, kernel %v", h, k, tc.expected.hop, tc.expected.kernel)
			}
		})
	}
	if n := testing.AllocsPerRun(100, func() { parseRxCmsgs(tests[0].oob) }); n != 0 {
		t.Errorf("parseRxCmsgs allocates %v times per call, want 0", n)
	}
}

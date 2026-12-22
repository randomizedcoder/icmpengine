package icmpengine

import "encoding/binary"

// ICMP echo types (RFC 792, RFC 4443).
const (
	icmpTypeEchoRequest4 = 8
	icmpTypeEchoRequest6 = 128
	icmpTypeEchoReply4   = 0
	icmpTypeEchoReply6   = 129
)

// nonceLen is the length of the random value that starts the payload of an
// echo request whose payload has room for it. The reply must return it, which
// someone who does not see the request cannot do.
const nonceLen = 8

// echoPattern is the payload of an echo request, as far as a reply is read:
// the repeating 0x00..0xff pattern iputils ping uses. With a nonce, the first
// nonceLen bytes carry that instead.
var echoPattern = func() (p [receiveBufferMax]byte) {
	for i := range p {
		p[i] = byte(i)
	}
	return p
}()

// echoPacket is the wire form of one Ping's echo requests. Its packets differ
// only in their sequence number and nonce, so the buffer is built once and each
// packet patches those (and, for IPv4, the checksum) in place: sending
// allocates nothing. The buffer is reused by every call of wire, so it belongs
// to one goroutine and each packet must be written before the next is built.
type echoPacket struct {
	buf []byte
	// sum is the folded ones' complement sum of the IPv4 packet with the
	// sequence, checksum and nonce fields zero. Unused for IPv6, whose
	// checksum the kernel fills in (it covers a pseudo-header only the kernel
	// knows).
	sum uint32
	v4  bool
	// nonce reports that the payload starts with a nonce: it has room for one.
	nonce bool
}

// newEchoPacket builds the echo request for proto with the given identifier
// and payloadSize data bytes: the repeating 0x00..0xff pattern iputils ping
// uses, after nonceLen bytes left for the nonce if the payload has room.
func newEchoPacket(id int, proto protocol, payloadSize int) echoPacket {
	buf := make([]byte, echoHeaderLen+payloadSize)
	if len(buf) < echoHeaderLen {
		return echoPacket{} // unreachable: Ping rejects a negative payload size
	}
	buf[0] = icmpTypeEchoRequest6
	if proto == proto4 {
		buf[0] = icmpTypeEchoRequest4
	}
	binary.BigEndian.PutUint16(buf[4:6], uint16(id)) //nolint:gosec // the identifier is 16 bits on the wire
	data := buf[echoHeaderLen:]
	for i := range data {
		data[i] = byte(i)
	}
	p := echoPacket{buf: buf, v4: proto == proto4, nonce: len(data) >= nonceLen}
	if p.nonce {
		clear(data[:nonceLen])
	}
	if p.v4 {
		p.sum = foldSum(onesSum(buf))
	}
	return p
}

// withSeq returns the packet for wire sequence seq, for a packet without a
// nonce. The slice is the packet's own buffer: it is valid until the next
// withSeq or withNonce call.
func (p *echoPacket) withSeq(seq sequence) []byte {
	b := p.buf
	if len(b) < echoHeaderLen {
		return b // unreachable: newEchoPacket always allocates the header
	}
	binary.BigEndian.PutUint16(b[6:8], uint16(seq))
	if p.v4 {
		binary.BigEndian.PutUint16(b[2:4], ^uint16(foldSum(p.sum+uint32(seq)))) //nolint:gosec // foldSum's result fits 16 bits
	}
	return b
}

// withNonce is withSeq for a packet whose payload starts with a nonce
// (p.nonce): it sets that too.
func (p *echoPacket) withNonce(seq sequence, nonce uint64) []byte {
	b := p.buf
	if len(b) < echoHeaderLen+nonceLen {
		return b // unreachable: p.nonce says the payload has room
	}
	binary.BigEndian.PutUint16(b[6:8], uint16(seq))
	binary.BigEndian.PutUint64(b[echoHeaderLen:], nonce)
	if p.v4 {
		// The nonce starts at an even offset: four 16-bit words.
		sum := p.sum + uint32(seq) +
			uint32(nonce>>48) + uint32(nonce>>32&0xffff) + uint32(nonce>>16&0xffff) + uint32(nonce&0xffff)
		binary.BigEndian.PutUint16(b[2:4], ^uint16(foldSum(sum))) //nolint:gosec // foldSum's result fits 16 bits
	}
	return b
}

// wire returns the packet for wire sequence seq, with nonce if it carries one.
func (p *echoPacket) wire(seq sequence, nonce uint64) []byte {
	if p.nonce {
		return p.withNonce(seq, nonce)
	}
	return p.withSeq(seq)
}

// onesSum adds b as big-endian 16-bit words, an odd last byte padded with a
// zero (RFC 1071). It cannot overflow below 128 KiB of input.
func onesSum(b []byte) uint32 {
	var s uint32
	for ; len(b) >= 2; b = b[2:] {
		s += uint32(binary.BigEndian.Uint16(b))
	}
	if len(b) == 1 {
		s += uint32(b[0]) << 8
	}
	return s
}

// foldSum folds the carries of a ones' complement sum back into 16 bits.
func foldSum(s uint32) uint32 {
	s = s>>16 + s&0xffff
	return s>>16 + s&0xffff
}

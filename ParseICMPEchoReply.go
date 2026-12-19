package icmpengine

import (
	"bytes"
	"encoding/binary"
	"errors"
)

var (
	errMessageTooShort = errors.New("message too short")
)

// echoHeaderLen is the length of the ICMP / ICMPv6 echo header.
const echoHeaderLen = 8

// ICMPEchoReply represents Echo Reply messages
// per the IPv4/rfc792 and IPv6/rfc2463 ( see extended comments below )
type ICMPEchoReply struct {
	Type       uint8
	Code       uint8
	Checksum   uint16
	Identifier uint16
	Seq        uint16
}

// parseEchoReply decodes the 8-byte echo header at the start of b, reporting
// false if b is shorter than that. It is the receiver's per-packet parser:
// no allocation, and one length check that covers every field load.
func parseEchoReply(b []byte) (ICMPEchoReply, bool) {
	if len(b) < echoHeaderLen {
		return ICMPEchoReply{}, false
	}
	return ICMPEchoReply{
		Type:       b[0],
		Code:       b[1],
		Checksum:   binary.BigEndian.Uint16(b[2:4]),
		Identifier: binary.BigEndian.Uint16(b[4:6]),
		Seq:        binary.BigEndian.Uint16(b[6:8]),
	}, true
}

// ParseICMPEchoReply parses the 8-byte header of an ICMP or ICMPv6 echo reply
// (the two share a layout, see the diagrams below). It returns an error if b
// is shorter than the header; any data after the header is ignored.
func ParseICMPEchoReply(b []byte) (*ICMPEchoReply, error) {
	er, ok := parseEchoReply(b)
	if !ok {
		return nil, errMessageTooShort
	}
	return &er, nil
}

// ParseICMPEchoReplyBB is ParseICMPEchoReply for a bytes.Buffer. It reads the
// buffer's unread bytes without consuming them.
//
//nolint:gocritic // hugeParam: the by-value bytes.Buffer is the published signature
func ParseICMPEchoReplyBB(b bytes.Buffer) (*ICMPEchoReply, error) {
	return ParseICMPEchoReply(b.Bytes()) // bce:ok Buffer.Bytes slices its own storage
}

// IPv4
// https://tools.ietf.org/html/rfc792#page-14

// Echo or Echo Reply Message

//    0                   1                   2                   3
//    0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
//    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//    |     Type      |     Code      |          Checksum             |
//    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//    |           Identifier          |        Sequence Number        |
//    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//    |     Data ...
//    +-+-+-+-+-

// IPv6
// https://tools.ietf.org/html/rfc2463#page-12

// 4.2 Echo Reply Message

//    0                   1                   2                   3
//    0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
//    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//    |     Type      |     Code      |          Checksum             |
//    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//    |           Identifier          |        Sequence Number        |
//    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//    |     Data ...
//    +-+-+-+-+-

package proto

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

const (
	maxDNSQuestions = 64
	maxDNSJumps     = 16
	maxDNSNameLen   = 253
)

var (
	ErrDNSTruncated       = errors.New("proto/dns: truncated DNS message")
	ErrDNSCompressionLoop = errors.New("proto/dns: compression pointer loop or excessive jumps")
	ErrDNSMalformedName   = errors.New("proto/dns: malformed QNAME label or pointer")
)

// DNSQuestion represents a single decoded question entry from the DNS Question section.
type DNSQuestion struct {
	Name  string
	Type  uint16
	Class uint16
}

// DNSMessage represents a decoded RFC 1035 DNS header and Question section.
type DNSMessage struct {
	ID         uint16
	IsResponse bool
	Opcode     uint8
	AA         bool
	TC         bool
	RD         bool
	RA         bool
	RCode      uint8
	QDCount    uint16
	ANCount    uint16
	NSCount    uint16
	ARCount    uint16
	Questions  []DNSQuestion
}

// ParseDNS decodes a 12-byte RFC 1035 DNS header and safely unpacks its Question section.
func ParseDNS(data []byte) (DNSMessage, error) {
	if len(data) < 12 {
		return DNSMessage{}, fmt.Errorf("%w: length %d < 12", ErrDNSTruncated, len(data))
	}

	flags := binary.BigEndian.Uint16(data[2:4])
	msg := DNSMessage{
		ID:         binary.BigEndian.Uint16(data[0:2]),
		IsResponse: (flags>>15)&0x1 == 1,
		Opcode:     uint8((flags >> 11) & 0x0F),
		AA:         (flags>>10)&0x1 == 1,
		TC:         (flags>>9)&0x1 == 1,
		RD:         (flags>>8)&0x1 == 1,
		RA:         (flags>>7)&0x1 == 1,
		RCode:      uint8(flags & 0x0F),
		QDCount:    binary.BigEndian.Uint16(data[4:6]),
		ANCount:    binary.BigEndian.Uint16(data[6:8]),
		NSCount:    binary.BigEndian.Uint16(data[8:10]),
		ARCount:    binary.BigEndian.Uint16(data[10:12]),
	}

	if msg.QDCount > maxDNSQuestions {
		return DNSMessage{}, fmt.Errorf("%w: excessive QDCOUNT %d", ErrDNSMalformedName, msg.QDCount)
	}

	offset := 12
	for i := 0; i < int(msg.QDCount); i++ {
		name, nextOff, err := decodeDNSName(data, offset)
		if err != nil {
			return DNSMessage{}, err
		}
		if nextOff+4 > len(data) {
			return DNSMessage{}, fmt.Errorf("%w: truncated question QTYPE/QCLASS", ErrDNSTruncated)
		}
		q := DNSQuestion{
			Name:  name,
			Type:  binary.BigEndian.Uint16(data[nextOff : nextOff+2]),
			Class: binary.BigEndian.Uint16(data[nextOff+2 : nextOff+4]),
		}
		msg.Questions = append(msg.Questions, q)
		offset = nextOff + 4
	}

	return msg, nil
}

// decodeDNSName parses an RFC 1035 domain name with strict loop detection for 0xC0 pointers.
func decodeDNSName(msg []byte, startOffset int) (string, int, error) {
	if startOffset < 0 || startOffset >= len(msg) {
		return "", 0, fmt.Errorf("%w: name offset %d out of bounds", ErrDNSTruncated, startOffset)
	}

	var (
		builder    strings.Builder
		pos        = startOffset
		nextOffset = -1
		jumps      = 0
		visited    [maxDNSJumps + 1]int
		visitedLen = 0
	)

	for {
		if pos >= len(msg) {
			return "", 0, fmt.Errorf("%w: unexpected EOF inside QNAME", ErrDNSTruncated)
		}

		b := msg[pos]
		if b == 0x00 {
			if nextOffset == -1 {
				nextOffset = pos + 1
			}
			return builder.String(), nextOffset, nil
		}

		switch b & 0xC0 {
		case 0x00:
			// Standard label (1..63 octets)
			labelLen := int(b & 0x3F)
			pos++
			if pos+labelLen > len(msg) {
				return "", 0, fmt.Errorf("%w: label length %d exceeds packet", ErrDNSTruncated, labelLen)
			}
			if builder.Len() > 0 {
				builder.WriteByte('.')
			}
			if builder.Len()+labelLen > maxDNSNameLen {
				return "", 0, fmt.Errorf("%w: domain exceeds %d characters", ErrDNSMalformedName, maxDNSNameLen)
			}
			builder.Write(msg[pos : pos+labelLen])
			pos += labelLen

		case 0xC0:
			// RFC 1035 Section 4.1.4 compression pointer (14-bit offset)
			if pos+1 >= len(msg) {
				return "", 0, fmt.Errorf("%w: truncated 2-byte compression pointer", ErrDNSTruncated)
			}
			target := int(b&0x3F)<<8 | int(msg[pos+1])
			if target >= len(msg) || target == pos {
				return "", 0, fmt.Errorf("%w: invalid compression target %d from %d", ErrDNSCompressionLoop, target, pos)
			}
			for i := 0; i < visitedLen; i++ {
				if visited[i] == pos || visited[i] == target {
					return "", 0, ErrDNSCompressionLoop
				}
			}
			if jumps >= maxDNSJumps {
				return "", 0, ErrDNSCompressionLoop
			}
			visited[visitedLen] = pos
			visitedLen++
			jumps++

			if nextOffset == -1 {
				nextOffset = pos + 2
			}
			pos = target

		default:
			// 0x40 and 0x80 extended label prefixes are deprecated/invalid in standard DNS QNAMEs.
			return "", 0, fmt.Errorf("%w: unsupported label prefix 0x%02x", ErrDNSMalformedName, b&0xC0)
		}
	}
}

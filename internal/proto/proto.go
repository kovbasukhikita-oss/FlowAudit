// Package proto implements manual, bounds-checked L2-L4 and DNS binary decoders.
package proto

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"

	"github.com/kovbasukhikita-oss/FlowAudit/internal/pcap"
)

const (
	EtherTypeIPv4       uint16 = 0x0800
	EtherTypeIPv6       uint16 = 0x86DD
	EtherTypeVLAN8021Q  uint16 = 0x8100
	EtherTypeVLAN8021AD uint16 = 0x88A8
	EtherTypeVLANQinQ   uint16 = 0x9100

	IPProtoICMP   uint8 = 1
	IPProtoTCP    uint8 = 6
	IPProtoUDP    uint8 = 17
	IPProtoICMPv6 uint8 = 58

	TCPFlagFIN uint8 = 0x01
	TCPFlagSYN uint8 = 0x02
	TCPFlagRST uint8 = 0x04
	TCPFlagPSH uint8 = 0x08
	TCPFlagACK uint8 = 0x10
	TCPFlagURG uint8 = 0x20
	TCPFlagECE uint8 = 0x40
	TCPFlagCWR uint8 = 0x80

	maxVLANTags      = 4
	maxIPv6ExtHeader = 8
)

var (
	ErrTruncatedL2   = errors.New("proto: truncated L2 frame")
	ErrUnsupportedL2 = errors.New("proto: unsupported link-layer type")
	ErrMalformedIPv4 = errors.New("proto: malformed or truncated IPv4 header")
	ErrMalformedIPv6 = errors.New("proto: malformed or truncated IPv6 header")
	ErrMalformedTCP  = errors.New("proto: malformed or truncated TCP header")
	ErrMalformedUDP  = errors.New("proto: malformed or truncated UDP header")
)

// EthernetFrame holds decoded IEEE 802.3 + optional 802.1Q/802.1ad VLAN tags.
type EthernetFrame struct {
	DstMAC    [6]byte
	SrcMAC    [6]byte
	VLANs     []uint16
	EtherType uint16
	Payload   []byte
}

// ParseEthernet parses an Ethernet II header and unwraps up to 4 stacked 802.1Q VLAN tags.
func ParseEthernet(data []byte) (EthernetFrame, error) {
	if len(data) < 14 {
		return EthernetFrame{}, fmt.Errorf("%w: length %d < 14", ErrTruncatedL2, len(data))
	}
	var frame EthernetFrame
	copy(frame.DstMAC[:], data[0:6])
	copy(frame.SrcMAC[:], data[6:12])
	etherType := binary.BigEndian.Uint16(data[12:14])
	offset := 14

	for i := 0; i < maxVLANTags; i++ {
		if etherType != EtherTypeVLAN8021Q && etherType != EtherTypeVLAN8021AD && etherType != EtherTypeVLANQinQ {
			break
		}
		if offset+4 > len(data) {
			return EthernetFrame{}, fmt.Errorf("%w: truncated 802.1Q VLAN tag", ErrTruncatedL2)
		}
		tci := binary.BigEndian.Uint16(data[offset : offset+2])
		vlanID := tci & 0x0FFF
		frame.VLANs = append(frame.VLANs, vlanID)
		etherType = binary.BigEndian.Uint16(data[offset+2 : offset+4])
		offset += 4
	}

	frame.EtherType = etherType
	frame.Payload = data[offset:]
	return frame, nil
}

// IPv4Header holds decoded RFC 791 IPv4 header fields.
type IPv4Header struct {
	Version    uint8
	IHL        uint8
	TOS        uint8
	TotalLen   uint16
	ID         uint16
	Flags      uint8
	FragOffset uint16
	TTL        uint8
	Protocol   uint8
	Checksum   uint16
	SrcIP      netip.Addr
	DstIP      netip.Addr
	Payload    []byte
	Truncated  bool
}

// ParseIPv4 decodes an IPv4 packet header and slices its payload cleanly.
func ParseIPv4(data []byte) (IPv4Header, error) {
	if len(data) < 20 {
		return IPv4Header{}, fmt.Errorf("%w: length %d < 20", ErrMalformedIPv4, len(data))
	}
	ver := data[0] >> 4
	if ver != 4 {
		return IPv4Header{}, fmt.Errorf("%w: version %d != 4", ErrMalformedIPv4, ver)
	}
	ihl := (data[0] & 0x0F) * 4
	if ihl < 20 || int(ihl) > len(data) {
		return IPv4Header{}, fmt.Errorf("%w: invalid IHL %d (len=%d)", ErrMalformedIPv4, ihl, len(data))
	}

	totalLen := binary.BigEndian.Uint16(data[2:4])
	if totalLen < uint16(ihl) {
		return IPv4Header{}, fmt.Errorf("%w: total length %d < IHL %d", ErrMalformedIPv4, totalLen, ihl)
	}

	flagsFrag := binary.BigEndian.Uint16(data[6:8])
	var srcBytes, dstBytes [4]byte
	copy(srcBytes[:], data[12:16])
	copy(dstBytes[:], data[16:20])

	end := int(totalLen)
	truncated := false
	if end > len(data) {
		end = len(data)
		truncated = true
	}

	return IPv4Header{
		Version:    ver,
		IHL:        ihl,
		TOS:        data[1],
		TotalLen:   totalLen,
		ID:         binary.BigEndian.Uint16(data[4:6]),
		Flags:      uint8(flagsFrag >> 13),
		FragOffset: (flagsFrag & 0x1FFF) * 8,
		TTL:        data[8],
		Protocol:   data[9],
		Checksum:   binary.BigEndian.Uint16(data[10:12]),
		SrcIP:      netip.AddrFrom4(srcBytes),
		DstIP:      netip.AddrFrom4(dstBytes),
		Payload:    data[ihl:end],
		Truncated:  truncated,
	}, nil
}

// IPv6Header holds decoded RFC 8200 IPv6 header fields and skips standard extension headers.
type IPv6Header struct {
	Version    uint8
	PayloadLen uint16
	NextHeader uint8
	FinalProto uint8
	HopLimit   uint8
	SrcIP      netip.Addr
	DstIP      netip.Addr
	Fragmented bool
	FragOffset uint16
	Payload    []byte
	Truncated  bool
}

// ParseIPv6 decodes an IPv6 header and traverses bounded extension headers.
func ParseIPv6(data []byte) (IPv6Header, error) {
	if len(data) < 40 {
		return IPv6Header{}, fmt.Errorf("%w: length %d < 40", ErrMalformedIPv6, len(data))
	}
	ver := data[0] >> 4
	if ver != 6 {
		return IPv6Header{}, fmt.Errorf("%w: version %d != 6", ErrMalformedIPv6, ver)
	}

	payloadLen := binary.BigEndian.Uint16(data[4:6])
	nextHdr := data[6]
	hopLimit := data[7]

	var srcBytes, dstBytes [16]byte
	copy(srcBytes[:], data[8:24])
	copy(dstBytes[:], data[24:40])

	end := 40 + int(payloadLen)
	truncated := false
	if end > len(data) {
		end = len(data)
		truncated = true
	}

	body := data[40:end]
	finalProto := nextHdr
	fragmented := false
	var fragOffset uint16

	for i := 0; i < maxIPv6ExtHeader; i++ {
		switch finalProto {
		case 0, 43, 60: // Hop-by-Hop, Routing, Destination Options
			if len(body) < 8 {
				return IPv6Header{}, fmt.Errorf("%w: truncated IPv6 extension header %d", ErrMalformedIPv6, finalProto)
			}
			extNext := body[0]
			extLen := (int(body[1]) + 1) * 8
			if extLen > len(body) {
				return IPv6Header{}, fmt.Errorf("%w: extension header length %d exceeds payload", ErrMalformedIPv6, extLen)
			}
			finalProto = extNext
			body = body[extLen:]
		case 44: // Fragment Header (fixed 8 bytes)
			if len(body) < 8 {
				return IPv6Header{}, fmt.Errorf("%w: truncated IPv6 fragment header", ErrMalformedIPv6)
			}
			extNext := body[0]
			offAndM := binary.BigEndian.Uint16(body[2:4])
			fragOffset = (offAndM >> 3) * 8
			moreFrags := (offAndM & 0x1) != 0
			fragmented = fragOffset > 0 || moreFrags
			finalProto = extNext
			body = body[8:]
		default:
			i = maxIPv6ExtHeader
		}
	}

	return IPv6Header{
		Version:    ver,
		PayloadLen: payloadLen,
		NextHeader: nextHdr,
		FinalProto: finalProto,
		HopLimit:   hopLimit,
		SrcIP:      netip.AddrFrom16(srcBytes),
		DstIP:      netip.AddrFrom16(dstBytes),
		Fragmented: fragmented,
		FragOffset: fragOffset,
		Payload:    body,
		Truncated:  truncated,
	}, nil
}

// TCPHeader holds decoded RFC 9293 TCP segment header fields.
type TCPHeader struct {
	SrcPort    uint16
	DstPort    uint16
	Seq        uint32
	Ack        uint32
	DataOffset uint8
	Flags      uint8
	Window     uint16
	Checksum   uint16
	Urgent     uint16
	Payload    []byte
}

func (t TCPHeader) HasFIN() bool { return t.Flags&TCPFlagFIN != 0 }
func (t TCPHeader) HasSYN() bool { return t.Flags&TCPFlagSYN != 0 }
func (t TCPHeader) HasRST() bool { return t.Flags&TCPFlagRST != 0 }
func (t TCPHeader) HasPSH() bool { return t.Flags&TCPFlagPSH != 0 }
func (t TCPHeader) HasACK() bool { return t.Flags&TCPFlagACK != 0 }

// ParseTCP decodes a TCP header and extracts the L7 segment payload.
func ParseTCP(data []byte) (TCPHeader, error) {
	if len(data) < 20 {
		return TCPHeader{}, fmt.Errorf("%w: length %d < 20", ErrMalformedTCP, len(data))
	}
	dataOff := (data[12] >> 4) * 4
	if dataOff < 20 || int(dataOff) > len(data) {
		return TCPHeader{}, fmt.Errorf("%w: invalid data offset %d (len=%d)", ErrMalformedTCP, dataOff, len(data))
	}
	return TCPHeader{
		SrcPort:    binary.BigEndian.Uint16(data[0:2]),
		DstPort:    binary.BigEndian.Uint16(data[2:4]),
		Seq:        binary.BigEndian.Uint32(data[4:8]),
		Ack:        binary.BigEndian.Uint32(data[8:12]),
		DataOffset: dataOff,
		Flags:      data[13],
		Window:     binary.BigEndian.Uint16(data[14:16]),
		Checksum:   binary.BigEndian.Uint16(data[16:18]),
		Urgent:     binary.BigEndian.Uint16(data[18:20]),
		Payload:    data[dataOff:],
	}, nil
}

// UDPHeader holds decoded RFC 768 UDP datagram header fields.
type UDPHeader struct {
	SrcPort   uint16
	DstPort   uint16
	Length    uint16
	Checksum  uint16
	Payload   []byte
	Truncated bool
}

// ParseUDP decodes a UDP header and bounds-checks the datagram payload.
func ParseUDP(data []byte) (UDPHeader, error) {
	if len(data) < 8 {
		return UDPHeader{}, fmt.Errorf("%w: length %d < 8", ErrMalformedUDP, len(data))
	}
	length := binary.BigEndian.Uint16(data[4:6])
	if length < 8 {
		return UDPHeader{}, fmt.Errorf("%w: UDP length %d < 8", ErrMalformedUDP, length)
	}
	end := int(length)
	truncated := false
	if end > len(data) {
		end = len(data)
		truncated = true
	}
	return UDPHeader{
		SrcPort:   binary.BigEndian.Uint16(data[0:2]),
		DstPort:   binary.BigEndian.Uint16(data[2:4]),
		Length:    length,
		Checksum:  binary.BigEndian.Uint16(data[6:8]),
		Payload:   data[8:end],
		Truncated: truncated,
	}, nil
}

// DecodedPacket aggregates L2, L3, L4, and DNS headers decoded from a single frame.
type DecodedPacket struct {
	VLANs          []uint16
	EtherType      uint16
	SrcIP          netip.Addr
	DstIP          netip.Addr
	TransportProto uint8
	SrcPort        uint16
	DstPort        uint16
	FragOffset     uint16
	TCP            *TCPHeader
	UDP            *UDPHeader
	DNS            *DNSMessage
	Payload        []byte
}

// DecodePacket decodes a captured frame across L2 (Ethernet/RawIP/LinuxSLL), L3 (IPv4/IPv6),
// L4 (TCP/UDP), and opportunistic DNS on port 53.
func DecodePacket(linkType uint32, raw []byte) (DecodedPacket, error) {
	var out DecodedPacket
	var l3 []byte

	switch linkType {
	case pcap.LinkTypeEthernet:
		eth, err := ParseEthernet(raw)
		if err != nil {
			return DecodedPacket{}, err
		}
		out.VLANs = eth.VLANs
		out.EtherType = eth.EtherType
		l3 = eth.Payload
	case pcap.LinkTypeRawIP:
		if len(raw) < 1 {
			return DecodedPacket{}, ErrTruncatedL2
		}
		switch raw[0] >> 4 {
		case 4:
			out.EtherType = EtherTypeIPv4
		case 6:
			out.EtherType = EtherTypeIPv6
		default:
			return DecodedPacket{}, ErrMalformedIPv4
		}
		l3 = raw
	case pcap.LinkTypeLinuxSLL:
		if len(raw) < 16 {
			return DecodedPacket{}, ErrTruncatedL2
		}
		out.EtherType = binary.BigEndian.Uint16(raw[14:16])
		l3 = raw[16:]
	default:
		return DecodedPacket{}, fmt.Errorf("%w: %d", ErrUnsupportedL2, linkType)
	}

	var l4 []byte
	switch out.EtherType {
	case EtherTypeIPv4:
		ip4, err := ParseIPv4(l3)
		if err != nil {
			return DecodedPacket{}, err
		}
		out.SrcIP = ip4.SrcIP
		out.DstIP = ip4.DstIP
		out.TransportProto = ip4.Protocol
		out.FragOffset = ip4.FragOffset
		l4 = ip4.Payload
	case EtherTypeIPv6:
		ip6, err := ParseIPv6(l3)
		if err != nil {
			return DecodedPacket{}, err
		}
		out.SrcIP = ip6.SrcIP
		out.DstIP = ip6.DstIP
		out.TransportProto = ip6.FinalProto
		out.FragOffset = ip6.FragOffset
		l4 = ip6.Payload
	default:
		// Non-IP frame (e.g., ARP 0x0806, LLDP 0x88CC): return L2 info cleanly without error.
		out.Payload = l3
		return out, nil
	}

	if out.FragOffset > 0 {
		out.Payload = l4
		return out, nil
	}

	switch out.TransportProto {
	case IPProtoTCP:
		tcp, err := ParseTCP(l4)
		if err != nil {
			return DecodedPacket{}, err
		}
		out.TCP = &tcp
		out.SrcPort = tcp.SrcPort
		out.DstPort = tcp.DstPort
		out.Payload = tcp.Payload
		if (tcp.SrcPort == 53 || tcp.DstPort == 53) && len(tcp.Payload) >= 14 {
			dnsLen := int(binary.BigEndian.Uint16(tcp.Payload[0:2]))
			if dnsLen >= 12 && 2+dnsLen <= len(tcp.Payload) {
				if dnsMsg, err := ParseDNS(tcp.Payload[2 : 2+dnsLen]); err == nil {
					out.DNS = &dnsMsg
				}
			}
		}
	case IPProtoUDP:
		udp, err := ParseUDP(l4)
		if err != nil {
			return DecodedPacket{}, err
		}
		out.UDP = &udp
		out.SrcPort = udp.SrcPort
		out.DstPort = udp.DstPort
		out.Payload = udp.Payload
		if (udp.SrcPort == 53 || udp.DstPort == 53) && len(udp.Payload) >= 12 {
			if dnsMsg, err := ParseDNS(udp.Payload); err == nil {
				out.DNS = &dnsMsg
			}
		}
	default:
		out.Payload = l4
	}

	return out, nil
}

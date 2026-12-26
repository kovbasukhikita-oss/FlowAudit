package proto

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/kovbasukhikita-oss/FlowAudit/internal/pcap"
)

func TestDecodeVLANIPv4TCP(t *testing.T) {
	src := netip.MustParseAddr("192.168.10.25")
	dst := netip.MustParseAddr("198.51.100.80")
	payload := []byte("HELLO")
	raw := pcap.BuildEthernetIPv4TCP(src, dst, 49152, 443, TCPFlagSYN|TCPFlagACK, payload, 120)

	dec, err := DecodePacket(pcap.LinkTypeEthernet, raw)
	if err != nil {
		t.Fatalf("DecodePacket failed: %v", err)
	}
	if len(dec.VLANs) != 1 || dec.VLANs[0] != 120 {
		t.Fatalf("got VLANs %v, want [120]", dec.VLANs)
	}
	if dec.SrcIP != src || dec.DstIP != dst {
		t.Fatalf("got IPs %s -> %s, want %s -> %s", dec.SrcIP, dec.DstIP, src, dst)
	}
	if dec.TCP == nil || !dec.TCP.HasSYN() || !dec.TCP.HasACK() || dec.TCP.HasRST() || dec.TCP.HasFIN() {
		t.Fatalf("unexpected TCP flags: %+v", dec.TCP)
	}
	if dec.SrcPort != 49152 || dec.DstPort != 443 {
		t.Fatalf("unexpected ports: %d -> %d", dec.SrcPort, dec.DstPort)
	}
	if string(dec.Payload) != "HELLO" {
		t.Fatalf("got payload %q, want HELLO", string(dec.Payload))
	}
}

func TestDecodeIPv6UDPDNS(t *testing.T) {
	src := netip.MustParseAddr("2001:db8::10")
	dst := netip.MustParseAddr("2001:4860:4860::8888")
	dnsWire := pcap.BuildDNSQuery(0xbeef, "sub.api.example.org", 28) // AAAA
	raw := pcap.BuildEthernetIPv6UDP(src, dst, 53000, 53, dnsWire)

	dec, err := DecodePacket(pcap.LinkTypeEthernet, raw)
	if err != nil {
		t.Fatalf("DecodePacket IPv6 failed: %v", err)
	}
	if dec.SrcIP != src || dec.DstIP != dst {
		t.Fatalf("IPv6 addr mismatch: %s -> %s", dec.SrcIP, dec.DstIP)
	}
	if dec.UDP == nil || dec.DstPort != 53 {
		t.Fatalf("expected UDP/53, got %+v", dec.UDP)
	}
	if dec.DNS == nil || len(dec.DNS.Questions) != 1 {
		t.Fatalf("expected decoded DNS question, got %+v", dec.DNS)
	}
	if dec.DNS.Questions[0].Name != "sub.api.example.org" || dec.DNS.Questions[0].Type != 28 {
		t.Fatalf("unexpected DNS question: %+v", dec.DNS.Questions[0])
	}
}

func TestDNSValidCompressionPointer(t *testing.T) {
	// Question 1 at offset 12: "example.com" (12..25), QTYPE(25..27), QCLASS(27..29)
	// Question 2 at offset 29: "www" + pointer to offset 12 (0xC0 0x0C)
	pkt := make([]byte, 0, 48)
	hdr := make([]byte, 12)
	binary.BigEndian.PutUint16(hdr[0:2], 0x1111)
	binary.BigEndian.PutUint16(hdr[4:6], 2) // QDCOUNT = 2
	pkt = append(pkt, hdr...)
	pkt = append(pkt, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0)
	pkt = append(pkt, 0, 1, 0, 1) // A IN
	pkt = append(pkt, 3, 'w', 'w', 'w', 0xC0, 0x0C)
	pkt = append(pkt, 0, 1, 0, 1) // A IN

	msg, err := ParseDNS(pkt)
	if err != nil {
		t.Fatalf("ParseDNS failed: %v", err)
	}
	if len(msg.Questions) != 2 {
		t.Fatalf("got %d questions, want 2", len(msg.Questions))
	}
	if msg.Questions[0].Name != "example.com" || msg.Questions[1].Name != "www.example.com" {
		t.Fatalf("unexpected compressed names: %+v", msg.Questions)
	}
}

func TestDNSCompressionLoopsRejectedWithoutHang(t *testing.T) {
	// 1. Direct self-pointer at offset 12 -> 0xC0 0x0C
	selfLoop := make([]byte, 18)
	binary.BigEndian.PutUint16(selfLoop[4:6], 1)
	selfLoop[12] = 0xC0
	selfLoop[13] = 0x0C
	if _, err := ParseDNS(selfLoop); !errors.Is(err, ErrDNSCompressionLoop) {
		t.Errorf("self-loop: got %v, want ErrDNSCompressionLoop", err)
	}

	// 2. Mutual 2-hop cycle: offset 12 -> pointer to 14; offset 14 -> pointer to 12
	mutualLoop := make([]byte, 20)
	binary.BigEndian.PutUint16(mutualLoop[4:6], 1)
	mutualLoop[12] = 0xC0
	mutualLoop[13] = 14
	mutualLoop[14] = 0xC0
	mutualLoop[15] = 12
	if _, err := ParseDNS(mutualLoop); !errors.Is(err, ErrDNSCompressionLoop) {
		t.Errorf("mutual-loop: got %v, want ErrDNSCompressionLoop", err)
	}

	// 3. Out-of-bounds pointer target: 0xC0 0xFF on 18-byte message
	oobPtr := make([]byte, 18)
	binary.BigEndian.PutUint16(oobPtr[4:6], 1)
	oobPtr[12] = 0xC0
	oobPtr[13] = 0xFF
	if _, err := ParseDNS(oobPtr); !errors.Is(err, ErrDNSCompressionLoop) {
		t.Errorf("oob pointer: got %v, want ErrDNSCompressionLoop", err)
	}

	// 4. Overlong domain > 253 bytes via repeated label chain
	var chain []byte
	hdr := make([]byte, 12)
	binary.BigEndian.PutUint16(hdr[4:6], 1)
	chain = append(chain, hdr...)
	for i := 0; i < 6; i++ {
		label := strings.Repeat("a", 50)
		chain = append(chain, byte(len(label)))
		chain = append(chain, label...)
	}
	chain = append(chain, 0, 0, 1, 0, 1)
	if _, err := ParseDNS(chain); !errors.Is(err, ErrDNSMalformedName) {
		t.Errorf("overlong domain: got %v, want ErrDNSMalformedName", err)
	}
}

func TestTruncatedAndCorruptProtocolsNoPanic(t *testing.T) {
	badFrames := [][]byte{
		{},
		{0x00, 0x01, 0x02},
		// Truncated VLAN tag
		{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0x81, 0x00, 0x00},
		// Ethernet + IPv4 with invalid IHL=2 (8 bytes)
		{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0x08, 0x00, 0x42, 0, 0, 20, 0, 0, 0, 0, 64, 6, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2},
		// Ethernet + IPv4 with TotalLen < IHL
		{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0x08, 0x00, 0x45, 0, 0, 10, 0, 0, 0, 0, 64, 6, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2},
		// Ethernet + truncated IPv6
		{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0x86, 0xDD, 0x60, 0, 0, 0},
	}

	for i, bf := range badFrames {
		if _, err := DecodePacket(pcap.LinkTypeEthernet, bf); err == nil {
			t.Errorf("case %d: expected error for malformed frame, got nil", i)
		}
	}

	// Truncated TCP data offset > len
	badTCP := make([]byte, 20)
	badTCP[12] = 15 << 4 // 60 bytes offset in 20-byte slice
	if _, err := ParseTCP(badTCP); !errors.Is(err, ErrMalformedTCP) {
		t.Errorf("bad TCP offset: got %v, want ErrMalformedTCP", err)
	}

	// Malformed UDP length < 8
	badUDP := make([]byte, 8)
	binary.BigEndian.PutUint16(badUDP[4:6], 4)
	if _, err := ParseUDP(badUDP); !errors.Is(err, ErrMalformedUDP) {
		t.Errorf("bad UDP length: got %v, want ErrMalformedUDP", err)
	}
}

func TestIPv6ExtHeaderHdrExtLenMaxUint8NoOverflow(t *testing.T) {
	// Test Hop-by-Hop (0), Routing (43), and Destination Options (60) with HdrExtLen = 0xFF (255).
	// True extension header length must be (255 + 1) * 8 = 2048 bytes, NOT uint8(255+1)*8 = 0.
	for _, extCode := range []uint8{0, 43, 60} {
		shortPkt := make([]byte, 40+16)
		shortPkt[0] = 0x60 // IPv6
		binary.BigEndian.PutUint16(shortPkt[4:6], 16)
		shortPkt[6] = extCode // NextHeader
		shortPkt[7] = 64
		shortPkt[40] = IPProtoUDP // extNext
		shortPkt[41] = 0xFF       // HdrExtLen = 255 -> 2048 bytes (> 16-byte buffer)

		if _, err := ParseIPv6(shortPkt); !errors.Is(err, ErrMalformedIPv6) {
			t.Fatalf("extCode=%d with HdrExtLen=0xFF on 16B payload: got err=%v, want ErrMalformedIPv6", extCode, err)
		}
	}

	// Verify a full valid 2048-byte extension header advances cleanly to the inner UDP header.
	fullBodyLen := 2048 + 8
	validPkt := make([]byte, 40+fullBodyLen)
	validPkt[0] = 0x60
	binary.BigEndian.PutUint16(validPkt[4:6], uint16(fullBodyLen))
	validPkt[6] = 60 // Destination Options
	validPkt[7] = 64
	validPkt[40] = IPProtoUDP
	validPkt[41] = 0xFF // (255 + 1) * 8 = 2048 bytes
	// Inner 8-byte UDP header at 40 + 2048
	binary.BigEndian.PutUint16(validPkt[40+2048:40+2050], 53000)
	binary.BigEndian.PutUint16(validPkt[40+2050:40+2052], 53)
	binary.BigEndian.PutUint16(validPkt[40+2052:40+2054], 8)

	ip6, err := ParseIPv6(validPkt)
	if err != nil {
		t.Fatalf("valid 2048B IPv6 extension header failed: %v", err)
	}
	if ip6.FinalProto != IPProtoUDP || len(ip6.Payload) != 8 {
		t.Fatalf("got FinalProto=%d len(Payload)=%d, want UDP(17) and 8", ip6.FinalProto, len(ip6.Payload))
	}
}

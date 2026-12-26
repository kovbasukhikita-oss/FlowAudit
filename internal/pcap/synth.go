package pcap

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"os"
	"time"
)

// SynthFrame describes a raw packet and timestamp for synthetic capture generation.
type SynthFrame struct {
	Timestamp time.Time
	Data      []byte
}

// BuildPCAP serializes frames into a valid Classic PCAP byte buffer.
func BuildPCAP(order binary.ByteOrder, nano bool, linkType uint32, frames []SynthFrame) []byte {
	var buf bytes.Buffer
	var global [24]byte

	var magic uint32 = 0xa1b2c3d4
	if nano {
		magic = 0xa1b23c4d
	}
	order.PutUint32(global[0:4], magic)
	order.PutUint16(global[4:6], 2)
	order.PutUint16(global[6:8], 4)
	order.PutUint32(global[8:12], 0)
	order.PutUint32(global[12:16], 0)
	order.PutUint32(global[16:20], 65535)
	order.PutUint32(global[20:24], linkType)
	buf.Write(global[:])

	for _, f := range frames {
		ts := f.Timestamp
		if ts.IsZero() {
			ts = time.Unix(1700000000, 0).UTC()
		}
		var rec [16]byte
		order.PutUint32(rec[0:4], uint32(ts.Unix()))
		if nano {
			order.PutUint32(rec[4:8], uint32(ts.Nanosecond()))
		} else {
			order.PutUint32(rec[4:8], uint32(ts.Nanosecond()/1000))
		}
		order.PutUint32(rec[8:12], uint32(len(f.Data)))
		order.PutUint32(rec[12:16], uint32(len(f.Data)))
		buf.Write(rec[:])
		buf.Write(f.Data)
	}
	return buf.Bytes()
}

// WritePCAPFile writes a synthetic Classic Little-Endian microsecond PCAP file to disk.
func WritePCAPFile(path string, frames []SynthFrame) error {
	raw := BuildPCAP(binary.LittleEndian, false, LinkTypeEthernet, frames)
	return os.WriteFile(path, raw, 0o600)
}

// BuildPCAPNG serializes frames into a valid PCAPNG stream (SHB + IDB + EPBs).
func BuildPCAPNG(order binary.ByteOrder, linkType uint32, frames []SynthFrame) []byte {
	var buf bytes.Buffer

	// 1. Section Header Block (28 bytes)
	var shb [28]byte
	order.PutUint32(shb[0:4], blockTypeSHB)
	order.PutUint32(shb[4:8], 28)
	order.PutUint32(shb[8:12], 0x1A2B3C4D)
	order.PutUint16(shb[12:14], 1)
	order.PutUint16(shb[14:16], 0)
	order.PutUint64(shb[16:24], 0xFFFFFFFFFFFFFFFF)
	order.PutUint32(shb[24:28], 28)
	buf.Write(shb[:])

	// 2. Interface Description Block (20 bytes, default 10^-6s resolution)
	var idb [20]byte
	order.PutUint32(idb[0:4], blockTypeIDB)
	order.PutUint32(idb[4:8], 20)
	order.PutUint16(idb[8:10], uint16(linkType))
	order.PutUint16(idb[10:12], 0)
	order.PutUint32(idb[12:16], 65535)
	order.PutUint32(idb[16:20], 20)
	buf.Write(idb[:])

	// 3. Enhanced Packet Blocks (EPB)
	for _, f := range frames {
		ts := f.Timestamp
		if ts.IsZero() {
			ts = time.Unix(1700000000, 0).UTC()
		}
		ticks := uint64(ts.Unix())*1_000_000 + uint64(ts.Nanosecond()/1000)
		paddedLen := (len(f.Data) + 3) & ^3
		totalLen := uint32(32 + paddedLen)

		block := make([]byte, totalLen)
		order.PutUint32(block[0:4], blockTypeEPB)
		order.PutUint32(block[4:8], totalLen)
		order.PutUint32(block[8:12], 0) // Interface ID 0
		order.PutUint32(block[12:16], uint32(ticks>>32))
		order.PutUint32(block[16:20], uint32(ticks&0xFFFFFFFF))
		order.PutUint32(block[20:24], uint32(len(f.Data)))
		order.PutUint32(block[24:28], uint32(len(f.Data)))
		copy(block[28:28+len(f.Data)], f.Data)
		order.PutUint32(block[totalLen-4:totalLen], totalLen)
		buf.Write(block)
	}

	return buf.Bytes()
}

// BuildEthernetIPv4TCP constructs a valid synthetic Ethernet + IPv4 + TCP packet.
func BuildEthernetIPv4TCP(srcIP, dstIP netip.Addr, srcPort, dstPort uint16, flags uint8, payload []byte, vlanID uint16) []byte {
	tcpLen := 20 + len(payload)
	ipLen := 20 + tcpLen
	ethHdrLen := 14
	if vlanID != 0 {
		ethHdrLen = 18
	}

	pkt := make([]byte, ethHdrLen+ipLen)
	// Dst MAC & Src MAC
	copy(pkt[0:6], []byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55})
	copy(pkt[6:12], []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff})
	if vlanID != 0 {
		binary.BigEndian.PutUint16(pkt[12:14], 0x8100)
		binary.BigEndian.PutUint16(pkt[14:16], vlanID&0x0FFF)
		binary.BigEndian.PutUint16(pkt[16:18], 0x0800)
	} else {
		binary.BigEndian.PutUint16(pkt[12:14], 0x0800)
	}

	ip := pkt[ethHdrLen : ethHdrLen+20]
	ip[0] = 0x45 // Version 4, IHL 5 (20 bytes)
	ip[1] = 0x00
	binary.BigEndian.PutUint16(ip[2:4], uint16(ipLen))
	binary.BigEndian.PutUint16(ip[4:6], 0x1234)
	binary.BigEndian.PutUint16(ip[6:8], 0x4000) // Don't Fragment
	ip[8] = 64                                  // TTL
	ip[9] = 6                                   // TCP
	s4 := srcIP.As4()
	d4 := dstIP.As4()
	copy(ip[12:16], s4[:])
	copy(ip[16:20], d4[:])

	tcp := pkt[ethHdrLen+20 : ethHdrLen+40]
	binary.BigEndian.PutUint16(tcp[0:2], srcPort)
	binary.BigEndian.PutUint16(tcp[2:4], dstPort)
	binary.BigEndian.PutUint32(tcp[4:8], 1000)
	binary.BigEndian.PutUint32(tcp[8:12], 0)
	tcp[12] = 5 << 4 // Data offset = 5 (20 bytes)
	tcp[13] = flags
	binary.BigEndian.PutUint16(tcp[14:16], 64240)
	copy(pkt[ethHdrLen+40:], payload)
	return pkt
}

// BuildEthernetIPv4UDP constructs a valid synthetic Ethernet + IPv4 + UDP packet.
func BuildEthernetIPv4UDP(srcIP, dstIP netip.Addr, srcPort, dstPort uint16, payload []byte) []byte {
	udpLen := 8 + len(payload)
	ipLen := 20 + udpLen
	pkt := make([]byte, 14+ipLen)

	copy(pkt[0:6], []byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55})
	copy(pkt[6:12], []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff})
	binary.BigEndian.PutUint16(pkt[12:14], 0x0800)

	ip := pkt[14:34]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(ipLen))
	ip[8] = 64
	ip[9] = 17 // UDP
	s4 := srcIP.As4()
	d4 := dstIP.As4()
	copy(ip[12:16], s4[:])
	copy(ip[16:20], d4[:])

	udp := pkt[34:42]
	binary.BigEndian.PutUint16(udp[0:2], srcPort)
	binary.BigEndian.PutUint16(udp[2:4], dstPort)
	binary.BigEndian.PutUint16(udp[4:6], uint16(udpLen))
	copy(pkt[42:], payload)
	return pkt
}

// BuildEthernetIPv6UDP constructs a valid synthetic Ethernet + IPv6 + UDP packet.
func BuildEthernetIPv6UDP(srcIP, dstIP netip.Addr, srcPort, dstPort uint16, payload []byte) []byte {
	udpLen := 8 + len(payload)
	pkt := make([]byte, 14+40+udpLen)

	copy(pkt[0:6], []byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55})
	copy(pkt[6:12], []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff})
	binary.BigEndian.PutUint16(pkt[12:14], 0x86DD)

	ip6 := pkt[14:54]
	ip6[0] = 0x60 // Version 6
	binary.BigEndian.PutUint16(ip6[4:6], uint16(udpLen))
	ip6[6] = 17 // Next Header: UDP
	ip6[7] = 64 // Hop Limit
	s16 := srcIP.As16()
	d16 := dstIP.As16()
	copy(ip6[8:24], s16[:])
	copy(ip6[24:40], d16[:])

	udp := pkt[54:62]
	binary.BigEndian.PutUint16(udp[0:2], srcPort)
	binary.BigEndian.PutUint16(udp[2:4], dstPort)
	binary.BigEndian.PutUint16(udp[4:6], uint16(udpLen))
	copy(pkt[62:], payload)
	return pkt
}

// BuildDNSQuery encodes a standard RFC 1035 DNS query message for a domain name.
func BuildDNSQuery(txID uint16, domain string, qtype uint16) []byte {
	var buf bytes.Buffer
	var hdr [12]byte
	binary.BigEndian.PutUint16(hdr[0:2], txID)
	binary.BigEndian.PutUint16(hdr[2:4], 0x0100) // Standard query, RD=1
	binary.BigEndian.PutUint16(hdr[4:6], 1)      // QDCOUNT = 1
	buf.Write(hdr[:])

	if domain != "" && domain != "." {
		start := 0
		for i := 0; i <= len(domain); i++ {
			if i == len(domain) || domain[i] == '.' {
				label := domain[start:i]
				if len(label) > 0 {
					buf.WriteByte(byte(len(label)))
					buf.WriteString(label)
				}
				start = i + 1
			}
		}
	}
	buf.WriteByte(0x00) // Root terminator

	var tail [4]byte
	binary.BigEndian.PutUint16(tail[0:2], qtype)
	binary.BigEndian.PutUint16(tail[2:4], 1) // IN
	buf.Write(tail[:])
	return buf.Bytes()
}

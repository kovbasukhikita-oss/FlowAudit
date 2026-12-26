package pcap

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"time"
)

const (
	blockTypeSHB uint32 = 0x0A0D0D0A // Section Header Block
	blockTypeIDB uint32 = 0x00000001 // Interface Description Block
	blockTypeSPB uint32 = 0x00000003 // Simple Packet Block
	blockTypeEPB uint32 = 0x00000006 // Enhanced Packet Block

	optEndOfOpt  uint16 = 0
	optIfTsResol uint16 = 9
)

type ifaceDesc struct {
	linkType uint32
	snapLen  uint32
	// nsPerTick stores nanoseconds per timestamp unit (default 1000ns = 1us).
	// For high-precision binary resolutions, ticksPerSec is used cleanly.
	ticksPerSec uint64
}

type pcapngReader struct {
	r          io.Reader
	order      binary.ByteOrder
	interfaces []ifaceDesc
}

func newPCAPNGReader(r io.Reader) (*pcapngReader, error) {
	ng := &pcapngReader{r: r}
	// The stream must begin with a valid Section Header Block (SHB).
	if err := ng.readFirstSHB(); err != nil {
		return nil, err
	}
	return ng, nil
}

func (ng *pcapngReader) format() Format { return FormatPCAPNG }

func (ng *pcapngReader) linkType() uint32 {
	if len(ng.interfaces) > 0 {
		return ng.interfaces[0].linkType
	}
	return LinkTypeEthernet
}

func (ng *pcapngReader) readFirstSHB() error {
	var prefix [12]byte
	if _, err := io.ReadFull(ng.r, prefix[:]); err != nil {
		return fmt.Errorf("%w: incomplete PCAPNG SHB prefix", ErrCorruptHeader)
	}
	if prefix[0] != 0x0a || prefix[1] != 0x0d || prefix[2] != 0x0d || prefix[3] != 0x0a {
		return ErrUnknownMagic
	}
	order, err := detectSHBOrder(prefix[8:12])
	if err != nil {
		return err
	}
	ng.order = order
	totalLen := order.Uint32(prefix[4:8])
	return ng.finishSHB(totalLen, prefix[8:12])
}

func detectSHBOrder(bom []byte) (binary.ByteOrder, error) {
	if len(bom) < 4 {
		return nil, ErrCorruptHeader
	}
	switch {
	case bom[0] == 0x4d && bom[1] == 0x3c && bom[2] == 0x2b && bom[3] == 0x1a:
		return binary.LittleEndian, nil
	case bom[0] == 0x1a && bom[1] == 0x2b && bom[2] == 0x3c && bom[3] == 0x4d:
		return binary.BigEndian, nil
	default:
		return nil, fmt.Errorf("%w: invalid PCAPNG byte-order magic 0x%x", ErrCorruptHeader, bom[:4])
	}
}

func (ng *pcapngReader) finishSHB(totalLen uint32, bom []byte) error {
	// Minimum SHB size: 4 (type) + 4 (len) + 4 (BOM) + 2 (maj) + 2 (min) + 8 (seclen) + 4 (trailing len) = 28 bytes.
	if totalLen < 28 || totalLen%4 != 0 || totalLen > MaxBlockSize {
		return fmt.Errorf("%w: invalid PCAPNG SHB total length %d", ErrCorruptHeader, totalLen)
	}
	// Already read 12 bytes (type, len, BOM). Remaining: totalLen - 12.
	rem := make([]byte, totalLen-12)
	if _, err := io.ReadFull(ng.r, rem); err != nil {
		return fmt.Errorf("%w: truncated PCAPNG SHB body", ErrCorruptHeader)
	}
	trailingLen := ng.order.Uint32(rem[len(rem)-4:])
	if trailingLen != totalLen {
		return fmt.Errorf("%w: SHB trailing length mismatch (%d != %d)", ErrCorruptHeader, trailingLen, totalLen)
	}
	_ = bom
	// Reset section-scoped interfaces when starting a new SHB.
	ng.interfaces = ng.interfaces[:0]
	return nil
}

func (ng *pcapngReader) nextPacket() (Packet, error) {
	for {
		var hdr [8]byte
		_, err := io.ReadFull(ng.r, hdr[:])
		if err != nil {
			if errors.Is(err, io.EOF) {
				return Packet{}, io.EOF
			}
			if errors.Is(err, io.ErrUnexpectedEOF) {
				return Packet{}, fmt.Errorf("%w: partial PCAPNG block header", ErrTruncatedPacket)
			}
			return Packet{}, err
		}

		blockType := ng.order.Uint32(hdr[0:4])
		// Note: 0x0A0D0D0A is endian-invariant; a new section could switch endianness!
		if blockType == blockTypeSHB {
			var bom [4]byte
			if _, err := io.ReadFull(ng.r, bom[:]); err != nil {
				return Packet{}, fmt.Errorf("%w: truncated subsequent SHB", ErrCorruptHeader)
			}
			order, err := detectSHBOrder(bom[:])
			if err != nil {
				return Packet{}, err
			}
			ng.order = order
			totalLen := order.Uint32(hdr[4:8])
			if err := ng.finishSHB(totalLen, bom[:]); err != nil {
				return Packet{}, err
			}
			continue
		}

		totalLen := ng.order.Uint32(hdr[4:8])
		if totalLen < 12 || totalLen%4 != 0 || totalLen > MaxBlockSize {
			return Packet{}, fmt.Errorf("%w: invalid PCAPNG block length %d (type 0x%x)", ErrCorruptHeader, totalLen, blockType)
		}

		bodyAndTrailer := make([]byte, totalLen-8)
		if _, err := io.ReadFull(ng.r, bodyAndTrailer); err != nil {
			return Packet{}, fmt.Errorf("%w: truncated PCAPNG block (type 0x%x)", ErrTruncatedPacket, blockType)
		}
		trailingLen := ng.order.Uint32(bodyAndTrailer[len(bodyAndTrailer)-4:])
		if trailingLen != totalLen {
			return Packet{}, fmt.Errorf("%w: PCAPNG block trailing length mismatch (%d != %d)", ErrCorruptHeader, trailingLen, totalLen)
		}
		body := bodyAndTrailer[:len(bodyAndTrailer)-4]

		switch blockType {
		case blockTypeIDB:
			if err := ng.parseIDB(body); err != nil {
				return Packet{}, err
			}
		case blockTypeEPB:
			return ng.parseEPB(body)
		case blockTypeSPB:
			return ng.parseSPB(body)
		default:
			// Ignore non-packet metadata blocks (NRB, ISB, Custom, etc.).
			continue
		}
	}
}

func (ng *pcapngReader) parseIDB(body []byte) error {
	// IDB body: [0:2] LinkType | [2:4] Reserved | [4:8] SnapLen | [8:] Options
	if len(body) < 8 {
		return fmt.Errorf("%w: IDB body shorter than 8 bytes", ErrCorruptHeader)
	}
	lt := uint32(ng.order.Uint16(body[0:2]))
	snap := ng.order.Uint32(body[4:8])
	ticksPerSec := uint64(1_000_000) // Default: 10^-6 s (microseconds)

	opts := body[8:]
	for len(opts) >= 4 {
		code := ng.order.Uint16(opts[0:2])
		length := int(ng.order.Uint16(opts[2:4]))
		opts = opts[4:]
		if code == optEndOfOpt {
			break
		}
		padded := (length + 3) & ^3
		if length > len(opts) || padded > len(opts) {
			return fmt.Errorf("%w: malformed IDB option length %d", ErrCorruptHeader, length)
		}
		val := opts[:length]
		opts = opts[padded:]

		if code == optIfTsResol && len(val) >= 1 {
			raw := val[0]
			if raw&0x80 == 0 {
				exp := int(raw & 0x7f)
				if exp <= 12 {
					ticksPerSec = uint64(math.Pow10(exp))
				}
			} else {
				exp := int(raw & 0x7f)
				if exp <= 32 {
					ticksPerSec = uint64(1) << exp
				}
			}
		}
	}

	ng.interfaces = append(ng.interfaces, ifaceDesc{
		linkType:    lt,
		snapLen:     snap,
		ticksPerSec: ticksPerSec,
	})
	return nil
}

func (ng *pcapngReader) parseEPB(body []byte) (Packet, error) {
	// EPB body: [0:4] InterfaceID | [4:8] TsHigh | [8:12] TsLow | [12:16] CapLen | [16:20] OrigLen | [20:] PacketData
	if len(body) < 20 {
		return Packet{}, fmt.Errorf("%w: EPB body shorter than 20 bytes", ErrCorruptHeader)
	}
	ifaceID := ng.order.Uint32(body[0:4])
	if int(ifaceID) >= len(ng.interfaces) {
		return Packet{}, fmt.Errorf("%w: EPB references undefined interface ID %d", ErrCorruptHeader, ifaceID)
	}
	iface := ng.interfaces[ifaceID]

	tsHigh := ng.order.Uint32(body[4:8])
	tsLow := ng.order.Uint32(body[8:12])
	capLen := ng.order.Uint32(body[12:16])
	origLen := ng.order.Uint32(body[16:20])

	if capLen > MaxPacketSize {
		return Packet{}, fmt.Errorf("%w: EPB capLen=%d", ErrPacketTooLarge, capLen)
	}
	if uint64(20)+uint64(capLen) > uint64(len(body)) {
		return Packet{}, fmt.Errorf("%w: EPB capLen %d exceeds block body %d", ErrTruncatedPacket, capLen, len(body)-20)
	}

	ticks := (uint64(tsHigh) << 32) | uint64(tsLow)
	ts := ticksToTime(ticks, iface.ticksPerSec)

	data := make([]byte, capLen)
	copy(data, body[20:20+capLen])

	return Packet{
		Timestamp:  ts,
		CaptureLen: capLen,
		OrigLen:    origLen,
		LinkType:   iface.linkType,
		Data:       data,
	}, nil
}

func (ng *pcapngReader) parseSPB(body []byte) (Packet, error) {
	// SPB body: [0:4] OrigLen | [4:] PacketData (always interface 0, no timestamp)
	if len(body) < 4 {
		return Packet{}, fmt.Errorf("%w: SPB body shorter than 4 bytes", ErrCorruptHeader)
	}
	if len(ng.interfaces) == 0 {
		return Packet{}, fmt.Errorf("%w: SPB without preceding IDB", ErrCorruptHeader)
	}
	iface := ng.interfaces[0]
	origLen := ng.order.Uint32(body[0:4])
	capLen := origLen
	if iface.snapLen > 0 && capLen > iface.snapLen {
		capLen = iface.snapLen
	}
	if int(capLen) > len(body)-4 {
		capLen = uint32(len(body) - 4)
	}
	if capLen > MaxPacketSize {
		return Packet{}, fmt.Errorf("%w: SPB capLen=%d", ErrPacketTooLarge, capLen)
	}
	data := make([]byte, capLen)
	copy(data, body[4:4+capLen])

	return Packet{
		Timestamp:  time.Unix(0, 0).UTC(),
		CaptureLen: capLen,
		OrigLen:    origLen,
		LinkType:   iface.linkType,
		Data:       data,
	}, nil
}

func ticksToTime(ticks uint64, ticksPerSec uint64) time.Time {
	if ticksPerSec == 0 {
		ticksPerSec = 1_000_000
	}
	sec := ticks / ticksPerSec
	rem := ticks % ticksPerSec
	// Compute nanoseconds without uint64 overflow for standard resolutions.
	nsec := (rem * 1_000_000_000) / ticksPerSec
	return time.Unix(int64(sec), int64(nsec)).UTC()
}

// Package pcap implements zero-dependency offline readers for Classic PCAP
// and PCAPNG capture files using explicit encoding/binary decoding.
package pcap

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"time"
)

const (
	// LinkTypeEthernet represents IEEE 802.3 Ethernet frames (DLT_EN10MB).
	LinkTypeEthernet uint32 = 1
	// LinkTypeRawIP represents raw IPv4/IPv6 packets without an L2 header (DLT_RAW).
	LinkTypeRawIP uint32 = 101
	// LinkTypeLinuxSLL represents Linux cooked capture v1 (DLT_LINUX_SLL).
	LinkTypeLinuxSLL uint32 = 113

	// MaxPacketSize bounds single-frame allocations against corrupted capture headers (16 MiB).
	MaxPacketSize uint32 = 16 * 1024 * 1024

	// MaxBlockSize bounds PCAPNG block allocations against malformed lengths (32 MiB).
	MaxBlockSize uint32 = 32 * 1024 * 1024
)

var (
	// ErrUnknownMagic indicates the input stream is neither Classic PCAP nor PCAPNG.
	ErrUnknownMagic = errors.New("pcap: unrecognized file magic header")
	// ErrCorruptHeader indicates a malformed or truncated global/block header.
	ErrCorruptHeader = errors.New("pcap: corrupt or truncated header")
	// ErrTruncatedPacket indicates an unexpected EOF inside a packet record.
	ErrTruncatedPacket = errors.New("pcap: truncated packet payload")
	// ErrPacketTooLarge indicates CapturedLen exceeds MaxPacketSize.
	ErrPacketTooLarge = errors.New("pcap: captured packet length exceeds safety limit")
)

// Format identifies the container format of an offline capture.
type Format string

const (
	FormatPCAP   Format = "pcap"
	FormatPCAPNG Format = "pcapng"
)

// Packet represents a single captured frame read from a PCAP or PCAPNG stream.
type Packet struct {
	Index      uint64
	Timestamp  time.Time
	CaptureLen uint32
	OrigLen    uint32
	LinkType   uint32
	Data       []byte
}

type packetReader interface {
	nextPacket() (Packet, error)
	linkType() uint32
	format() Format
}

// Reader streams packets sequentially from an offline PCAP or PCAPNG source.
type Reader struct {
	impl   packetReader
	closer io.Closer
	count  uint64
}

// Open opens a local .pcap or .pcapng file for passive reading.
func Open(path string) (*Reader, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	r, err := NewReader(bufio.NewReaderSize(f, 256*1024))
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	r.closer = f
	return r, nil
}

// NewReader inspects the first 4 magic bytes and initializes either a Classic PCAP
// or a PCAPNG reader.
func NewReader(r io.Reader) (*Reader, error) {
	var magic [4]byte
	if _, err := io.ReadFull(r, magic[:]); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, fmt.Errorf("%w: unable to read 4-byte magic", ErrCorruptHeader)
		}
		return nil, err
	}

	// PCAPNG Section Header Block magic: 0x0A0D0D0A (palindrome).
	if magic == [4]byte{0x0a, 0x0d, 0x0d, 0x0a} {
		combined := io.MultiReader(bytes.NewReader(magic[:]), r)
		ng, err := newPCAPNGReader(combined)
		if err != nil {
			return nil, err
		}
		return &Reader{impl: ng}, nil
	}

	classic, err := newClassicReader(magic, r)
	if err != nil {
		return nil, err
	}
	return &Reader{impl: classic}, nil
}

// Next returns the next Packet in the capture or io.EOF when complete.
func (r *Reader) Next() (Packet, error) {
	pkt, err := r.impl.nextPacket()
	if err != nil {
		return Packet{}, err
	}
	r.count++
	pkt.Index = r.count
	return pkt, nil
}

// Format returns FormatPCAP or FormatPCAPNG.
func (r *Reader) Format() Format {
	return r.impl.format()
}

// LinkType returns the primary data-link type of the capture.
func (r *Reader) LinkType() uint32 {
	return r.impl.linkType()
}

// Close closes the underlying file handle if opened via Open.
func (r *Reader) Close() error {
	if r.closer != nil {
		return r.closer.Close()
	}
	return nil
}

// classicReader parses Classic libpcap files (24-byte global header + 16-byte packet records).
type classicReader struct {
	r        io.Reader
	order    binary.ByteOrder
	nano     bool
	snapLen  uint32
	network  uint32
	verMajor uint16
	verMinor uint16
}

func newClassicReader(magic [4]byte, r io.Reader) (*classicReader, error) {
	cr := &classicReader{r: r}
	switch magic {
	case [4]byte{0xd4, 0xc3, 0xb2, 0xa1}:
		cr.order = binary.LittleEndian
		cr.nano = false
	case [4]byte{0xa1, 0xb2, 0xc3, 0xd4}:
		cr.order = binary.BigEndian
		cr.nano = false
	case [4]byte{0x4d, 0x3c, 0xb2, 0xa1}:
		cr.order = binary.LittleEndian
		cr.nano = true
	case [4]byte{0xa1, 0xb2, 0x3c, 0x4d}:
		cr.order = binary.BigEndian
		cr.nano = true
	default:
		return nil, fmt.Errorf("%w: 0x%02x%02x%02x%02x", ErrUnknownMagic, magic[0], magic[1], magic[2], magic[3])
	}

	// Remaining 20 bytes of the 24-byte Classic PCAP global header:
	// [0:2] Version Major | [2:4] Version Minor | [4:8] ThisZone | [8:12] SigFigs | [12:16] SnapLen | [16:20] Network
	var rest [20]byte
	if _, err := io.ReadFull(r, rest[:]); err != nil {
		return nil, fmt.Errorf("%w: incomplete 24-byte PCAP global header", ErrCorruptHeader)
	}

	cr.verMajor = cr.order.Uint16(rest[0:2])
	cr.verMinor = cr.order.Uint16(rest[2:4])
	cr.snapLen = cr.order.Uint32(rest[12:16])
	cr.network = cr.order.Uint32(rest[16:20])
	return cr, nil
}

func (cr *classicReader) format() Format   { return FormatPCAP }
func (cr *classicReader) linkType() uint32 { return cr.network }

func (cr *classicReader) nextPacket() (Packet, error) {
	var hdr [16]byte
	_, err := io.ReadFull(cr.r, hdr[:])
	if err != nil {
		if errors.Is(err, io.EOF) {
			return Packet{}, io.EOF
		}
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return Packet{}, fmt.Errorf("%w: partial 16-byte packet record header", ErrTruncatedPacket)
		}
		return Packet{}, err
	}

	tsSec := cr.order.Uint32(hdr[0:4])
	tsSub := cr.order.Uint32(hdr[4:8])
	inclLen := cr.order.Uint32(hdr[8:12])
	origLen := cr.order.Uint32(hdr[12:16])

	if inclLen > MaxPacketSize {
		return Packet{}, fmt.Errorf("%w: incl_len=%d", ErrPacketTooLarge, inclLen)
	}

	var nsec int64
	if cr.nano {
		nsec = int64(tsSub)
	} else {
		nsec = int64(tsSub) * 1000
	}

	data := make([]byte, inclLen)
	if _, err := io.ReadFull(cr.r, data); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return Packet{}, fmt.Errorf("%w: expected %d payload bytes", ErrTruncatedPacket, inclLen)
		}
		return Packet{}, err
	}

	return Packet{
		Timestamp:  time.Unix(int64(tsSec), nsec).UTC(),
		CaptureLen: inclLen,
		OrigLen:    origLen,
		LinkType:   cr.network,
		Data:       data,
	}, nil
}

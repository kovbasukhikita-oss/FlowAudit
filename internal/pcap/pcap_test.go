package pcap

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net/netip"
	"path/filepath"
	"testing"
	"time"
)

func sampleFrames() []SynthFrame {
	t0 := time.Date(2026, 5, 10, 12, 0, 0, 123456000, time.UTC)
	p1 := BuildEthernetIPv4TCP(
		netip.MustParseAddr("10.0.0.5"),
		netip.MustParseAddr("93.184.216.34"),
		51234,
		443,
		0x02,
		nil,
		0,
	)
	p2 := BuildEthernetIPv4UDP(
		netip.MustParseAddr("10.0.0.5"),
		netip.MustParseAddr("1.1.1.1"),
		55111,
		53,
		BuildDNSQuery(0x1a2b, "example.com", 1),
	)
	return []SynthFrame{
		{Timestamp: t0, Data: p1},
		{Timestamp: t0.Add(2500 * time.Microsecond), Data: p2},
	}
}

func TestClassicPCAPAllVariants(t *testing.T) {
	frames := sampleFrames()
	cases := []struct {
		name  string
		order binary.ByteOrder
		nano  bool
	}{
		{"LE_Micro", binary.LittleEndian, false},
		{"BE_Micro", binary.BigEndian, false},
		{"LE_Nano", binary.LittleEndian, true},
		{"BE_Nano", binary.BigEndian, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := BuildPCAP(tc.order, tc.nano, LinkTypeEthernet, frames)
			r, err := NewReader(bytes.NewReader(raw))
			if err != nil {
				t.Fatalf("NewReader failed: %v", err)
			}
			defer r.Close()

			if r.Format() != FormatPCAP {
				t.Fatalf("got format %s, want %s", r.Format(), FormatPCAP)
			}
			if r.LinkType() != LinkTypeEthernet {
				t.Fatalf("got linkType %d, want %d", r.LinkType(), LinkTypeEthernet)
			}

			var got []Packet
			for {
				pkt, err := r.Next()
				if errors.Is(err, io.EOF) {
					break
				}
				if err != nil {
					t.Fatalf("Next failed: %v", err)
				}
				got = append(got, pkt)
			}

			if len(got) != len(frames) {
				t.Fatalf("got %d packets, want %d", len(got), len(frames))
			}
			for i := range frames {
				if got[i].Index != uint64(i+1) {
					t.Errorf("pkt %d index=%d, want %d", i, got[i].Index, i+1)
				}
				if !got[i].Timestamp.Equal(frames[i].Timestamp) {
					t.Errorf("pkt %d ts=%v, want %v", i, got[i].Timestamp, frames[i].Timestamp)
				}
				if !bytes.Equal(got[i].Data, frames[i].Data) {
					t.Errorf("pkt %d payload mismatch", i)
				}
			}
		})
	}
}

func TestPCAPNGEndianVariants(t *testing.T) {
	frames := sampleFrames()
	for _, tc := range []struct {
		name  string
		order binary.ByteOrder
	}{
		{"PCAPNG_LE", binary.LittleEndian},
		{"PCAPNG_BE", binary.BigEndian},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := BuildPCAPNG(tc.order, LinkTypeEthernet, frames)
			r, err := NewReader(bytes.NewReader(raw))
			if err != nil {
				t.Fatalf("NewReader failed: %v", err)
			}

			if r.Format() != FormatPCAPNG {
				t.Fatalf("got format %s, want %s", r.Format(), FormatPCAPNG)
			}

			var count int
			for {
				pkt, err := r.Next()
				if errors.Is(err, io.EOF) {
					break
				}
				if err != nil {
					t.Fatalf("Next failed: %v", err)
				}
				if !pkt.Timestamp.Equal(frames[count].Timestamp) {
					t.Errorf("pkt %d ts=%v, want %v", count, pkt.Timestamp, frames[count].Timestamp)
				}
				if !bytes.Equal(pkt.Data, frames[count].Data) {
					t.Errorf("pkt %d data mismatch", count)
				}
				count++
			}
			if count != len(frames) {
				t.Fatalf("read %d packets, want %d", count, len(frames))
			}
		})
	}
}

func TestOpenFileRoundTrip(t *testing.T) {
	frames := sampleFrames()
	path := filepath.Join(t.TempDir(), "sample.pcap")
	if err := WritePCAPFile(path, frames); err != nil {
		t.Fatalf("WritePCAPFile: %v", err)
	}
	r, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer r.Close()

	pkt, err := r.Next()
	if err != nil {
		t.Fatalf("Next: %v", err)
	}
	if pkt.Index != 1 || len(pkt.Data) != len(frames[0].Data) {
		t.Fatalf("unexpected first packet: %+v", pkt)
	}
}

func TestMalformedAndTruncatedCapturesNoPanic(t *testing.T) {
	// 1. Empty / short input
	if _, err := NewReader(bytes.NewReader(nil)); !errors.Is(err, ErrCorruptHeader) {
		t.Errorf("empty stream: got %v, want ErrCorruptHeader", err)
	}
	if _, err := NewReader(bytes.NewReader([]byte{0xd4, 0xc3})); !errors.Is(err, ErrCorruptHeader) {
		t.Errorf("2-byte stream: got %v, want ErrCorruptHeader", err)
	}

	// 2. Unknown magic
	if _, err := NewReader(bytes.NewReader([]byte("NOT_A_PCAP_FILE_HEADER_1234"))); !errors.Is(err, ErrUnknownMagic) {
		t.Errorf("unknown magic: got %v, want ErrUnknownMagic", err)
	}

	// 3. Truncated Classic PCAP global header
	if _, err := NewReader(bytes.NewReader([]byte{0xd4, 0xc3, 0xb2, 0xa1, 0x02, 0x00})); !errors.Is(err, ErrCorruptHeader) {
		t.Errorf("short global hdr: got %v, want ErrCorruptHeader", err)
	}

	// 4. Truncated Classic PCAP packet payload
	valid := BuildPCAP(binary.LittleEndian, false, LinkTypeEthernet, sampleFrames()[:1])
	truncatedPayload := valid[:len(valid)-10]
	r, err := NewReader(bytes.NewReader(truncatedPayload))
	if err != nil {
		t.Fatalf("unexpected header error: %v", err)
	}
	if _, err := r.Next(); !errors.Is(err, ErrTruncatedPacket) {
		t.Errorf("truncated payload: got %v, want ErrTruncatedPacket", err)
	}

	// 5. Oversized incl_len safety guard
	oversized := make([]byte, 24+16)
	copy(oversized[:24], valid[:24])
	binary.LittleEndian.PutUint32(oversized[24+8:24+12], MaxPacketSize+1)
	r2, err := NewReader(bytes.NewReader(oversized))
	if err != nil {
		t.Fatalf("unexpected header error: %v", err)
	}
	if _, err := r2.Next(); !errors.Is(err, ErrPacketTooLarge) {
		t.Errorf("oversized packet: got %v, want ErrPacketTooLarge", err)
	}

	// 6. Malformed PCAPNG trailing length mismatch
	ng := BuildPCAPNG(binary.LittleEndian, LinkTypeEthernet, sampleFrames()[:1])
	ng[len(ng)-1] ^= 0xFF
	r3, err := NewReader(bytes.NewReader(ng))
	if err != nil {
		t.Fatalf("unexpected SHB error: %v", err)
	}
	if _, err := r3.Next(); !errors.Is(err, ErrCorruptHeader) {
		t.Errorf("corrupt EPB trailer: got %v, want ErrCorruptHeader", err)
	}
}

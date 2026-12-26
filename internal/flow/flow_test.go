package flow

import (
	"bytes"
	"encoding/binary"
	"math"
	"net/netip"
	"testing"
	"time"

	"github.com/kovbasukhikita-oss/FlowAudit/internal/pcap"
	"github.com/kovbasukhikita-oss/FlowAudit/internal/proto"
	"github.com/kovbasukhikita-oss/FlowAudit/internal/tlsaudit"
)

func TestFlowTrackerAggregationTLSAndIntervals(t *testing.T) {
	client := netip.MustParseAddr("10.10.1.5")
	server := netip.MustParseAddr("203.0.113.50")
	t0 := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)

	hello := tlsaudit.BuildClientHelloRecord(tlsaudit.ClientHelloSpec{
		ClientVersion:     tlsaudit.VersionTLS12,
		CipherSuites:      []uint16{0x1301, 0x1302},
		SNI:               "secure.service.internal",
		SupportedVersions: []uint16{tlsaudit.VersionTLS13},
		SupportedGroups:   []uint16{0x001d},
		ECPointFormats:    []uint8{0},
	})

	var frames []pcap.SynthFrame
	// 5 packets spaced strictly 2 seconds apart on the same 5-tuple
	for i := 0; i < 5; i++ {
		var payload []byte
		flags := proto.TCPFlagACK | proto.TCPFlagPSH
		if i == 0 {
			flags = proto.TCPFlagSYN
		} else if i == 1 {
			payload = hello
		}
		raw := pcap.BuildEthernetIPv4TCP(client, server, 54000, 8443, flags, payload, 0)
		frames = append(frames, pcap.SynthFrame{
			Timestamp: t0.Add(time.Duration(i*2) * time.Second),
			Data:      raw,
		})
	}

	rawPCAP := pcap.BuildPCAP(binary.LittleEndian, false, pcap.LinkTypeEthernet, frames)
	r, err := pcap.NewReader(bytes.NewReader(rawPCAP))
	if err != nil {
		t.Fatalf("NewReader: %v", err)
	}
	sum, err := IngestReader(r)
	if err != nil {
		t.Fatalf("IngestReader: %v", err)
	}

	if sum.TotalPackets != 5 || len(sum.Flows) != 1 {
		t.Fatalf("expected 5 packets in 1 flow, got %d packets in %d flows", sum.TotalPackets, len(sum.Flows))
	}
	fl := sum.Flows[0]
	if !fl.TLSDetected || fl.SNI != "secure.service.internal" || fl.JA3Hash == "" {
		t.Fatalf("TLS metadata missing: %+v", fl)
	}
	if fl.IntervalCount != 4 || math.Abs(fl.IntervalMeanSec-2.0) > 1e-6 || fl.IntervalCV() > 1e-6 {
		t.Fatalf("unexpected interval stats: count=%d mean=%f cv=%f", fl.IntervalCount, fl.IntervalMeanSec, fl.IntervalCV())
	}
}

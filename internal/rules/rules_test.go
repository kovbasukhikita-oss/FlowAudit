package rules

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"github.com/kovbasukhikita-oss/FlowAudit/internal/flow"
	"github.com/kovbasukhikita-oss/FlowAudit/internal/pcap"
	"github.com/kovbasukhikita-oss/FlowAudit/internal/proto"
	"github.com/kovbasukhikita-oss/FlowAudit/internal/tlsaudit"
)

func runPipelineOnFrames(t *testing.T, frames []pcap.SynthFrame) []Finding {
	t.Helper()
	raw := pcap.BuildPCAP(binary.LittleEndian, false, pcap.LinkTypeEthernet, frames)
	r, err := pcap.NewReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("pcap.NewReader: %v", err)
	}
	sum, err := flow.IngestReader(r)
	if err != nil {
		t.Fatalf("flow.IngestReader: %v", err)
	}
	return Evaluate(sum, DefaultConfig())
}

func TestRulePortScanDetection(t *testing.T) {
	scanner := netip.MustParseAddr("10.0.5.99")
	target := netip.MustParseAddr("10.0.5.10")
	t0 := time.Date(2026, 7, 1, 9, 0, 0, 0, time.UTC)

	var frames []pcap.SynthFrame
	for port := uint16(20); port < 40; port++ { // 20 distinct ports >= 15
		pkt := pcap.BuildEthernetIPv4TCP(scanner, target, 40000+port, port, proto.TCPFlagSYN, nil, 0)
		frames = append(frames, pcap.SynthFrame{
			Timestamp: t0.Add(time.Duration(port) * 10 * time.Millisecond),
			Data:      pkt,
		})
	}

	findings := runPipelineOnFrames(t, frames)
	if !hasRule(findings, RulePortScan) {
		t.Fatalf("expected %s (T1046), got %+v", RulePortScan, findings)
	}
}

func TestRuleSYNFloodDetection(t *testing.T) {
	attacker := netip.MustParseAddr("198.51.100.77")
	victim := netip.MustParseAddr("203.0.113.10")
	t0 := time.Date(2026, 7, 1, 9, 5, 0, 0, time.UTC)

	var frames []pcap.SynthFrame
	for i := 0; i < 120; i++ {
		pkt := pcap.BuildEthernetIPv4TCP(attacker, victim, uint16(30000+i), 443, proto.TCPFlagSYN, nil, 0)
		frames = append(frames, pcap.SynthFrame{
			Timestamp: t0.Add(time.Duration(i) * time.Millisecond),
			Data:      pkt,
		})
	}

	findings := runPipelineOnFrames(t, frames)
	if !hasRule(findings, RuleSYNFlood) {
		t.Fatalf("expected %s (T1498), got %+v", RuleSYNFlood, findings)
	}
}

func TestRuleWeakTLSDetection(t *testing.T) {
	client := netip.MustParseAddr("10.1.1.20")
	server := netip.MustParseAddr("172.16.0.44")
	t0 := time.Date(2026, 7, 1, 10, 0, 0, 0, time.UTC)

	weakHello := tlsaudit.BuildClientHelloRecord(tlsaudit.ClientHelloSpec{
		RecordVersion: tlsaudit.VersionTLS10,
		ClientVersion: tlsaudit.VersionTLS11, // Deprecated TLS 1.1
		CipherSuites:  []uint16{0x0005, 0x000A},
		SNI:           "old-portal.internal",
	})
	pkt := pcap.BuildEthernetIPv4TCP(client, server, 52100, 443, proto.TCPFlagPSH|proto.TCPFlagACK, weakHello, 0)
	findings := runPipelineOnFrames(t, []pcap.SynthFrame{{Timestamp: t0, Data: pkt}})

	if !hasRule(findings, RuleWeakTLS) {
		t.Fatalf("expected %s (CWE-327), got %+v", RuleWeakTLS, findings)
	}
}

func TestRuleDNSTunnelingDetection(t *testing.T) {
	host := netip.MustParseAddr("10.2.0.15")
	resolver := netip.MustParseAddr("8.8.8.8")
	t0 := time.Date(2026, 7, 1, 11, 0, 0, 0, time.UTC)

	exfilQueries := []string{
		"a9F3kL8mQ2pX7vB4nZ1wR6tY5uJ0cH8dG2sA.c2exfil.net",
		"x7M2pQ9vL4kR8nZ3wT6yB1uF5jC0hD7gS4eW.c2exfil.net",
		"q4W8eR2tY6uI0oP3aS7dF1gH5jK9lZ2xC6vB.c2exfil.net",
	}

	var frames []pcap.SynthFrame
	for i, qname := range exfilQueries {
		dnsMsg := pcap.BuildDNSQuery(uint16(0x200+i), qname, 16) // TXT
		pkt := pcap.BuildEthernetIPv4UDP(host, resolver, 55000+uint16(i), 53, dnsMsg)
		frames = append(frames, pcap.SynthFrame{
			Timestamp: t0.Add(time.Duration(i) * 300 * time.Millisecond),
			Data:      pkt,
		})
	}

	findings := runPipelineOnFrames(t, frames)
	if !hasRule(findings, RuleDNSTunneling) {
		t.Fatalf("expected %s (T1071.004), got %+v", RuleDNSTunneling, findings)
	}
}

func TestRuleC2BeaconingDetection(t *testing.T) {
	infected := netip.MustParseAddr("10.3.0.42")
	c2 := netip.MustParseAddr("198.51.100.200")
	t0 := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)

	var frames []pcap.SynthFrame
	// 10 periodic heartbeats spaced ~10s apart with tiny jitter (CV << 0.15)
	jitters := []time.Duration{0, 100 * time.Millisecond, -120 * time.Millisecond, 80 * time.Millisecond, -50 * time.Millisecond, 90 * time.Millisecond, -70 * time.Millisecond, 40 * time.Millisecond, -60 * time.Millisecond, 30 * time.Millisecond}
	for i := 0; i < 10; i++ {
		ts := t0.Add(time.Duration(i)*10*time.Second + jitters[i])
		pkt := pcap.BuildEthernetIPv4TCP(infected, c2, 58123, 8443, proto.TCPFlagPSH|proto.TCPFlagACK, []byte("PING"), 0)
		frames = append(frames, pcap.SynthFrame{Timestamp: ts, Data: pkt})
	}

	findings := runPipelineOnFrames(t, frames)
	if !hasRule(findings, RuleC2Beaconing) {
		t.Fatalf("expected %s (T1071), got %+v", RuleC2Beaconing, findings)
	}
}

func TestCleanEnterpriseTrafficZeroFalsePositives(t *testing.T) {
	client := netip.MustParseAddr("10.0.1.50")
	webServer := netip.MustParseAddr("93.184.216.34")
	dnsServer := netip.MustParseAddr("1.1.1.1")
	t0 := time.Date(2026, 7, 1, 14, 0, 0, 0, time.UTC)

	var frames []pcap.SynthFrame

	// 1. Normal DNS queries
	normalDomains := []string{
		"www.example.com",
		"api.github.com",
		"pkg.go.dev",
		"static.cloudflare.com",
	}
	for i, dom := range normalDomains {
		dns := pcap.BuildDNSQuery(uint16(100+i), dom, 1)
		pkt := pcap.BuildEthernetIPv4UDP(client, dnsServer, 51000+uint16(i), 53, dns)
		frames = append(frames, pcap.SynthFrame{
			Timestamp: t0.Add(time.Duration(i*700) * time.Millisecond),
			Data:      pkt,
		})
	}

	// 2. Modern TLS 1.3 handshake with strong AEAD cipher suites + irregular human browsing intervals
	modernHello := tlsaudit.BuildClientHelloRecord(tlsaudit.ClientHelloSpec{
		RecordVersion:     tlsaudit.VersionTLS10,
		ClientVersion:     tlsaudit.VersionTLS12,
		CipherSuites:      []uint16{0x0a0a, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f},
		SNI:               "www.example.com",
		SupportedVersions: []uint16{tlsaudit.VersionTLS13, tlsaudit.VersionTLS12},
		SupportedGroups:   []uint16{0x001d, 0x0017},
		ECPointFormats:    []uint8{0},
	})

	irregularOffsets := []time.Duration{
		1 * time.Second,
		1020 * time.Millisecond,
		1045 * time.Millisecond,
		3800 * time.Millisecond,
		4100 * time.Millisecond,
		19500 * time.Millisecond,
		21200 * time.Millisecond,
		48000 * time.Millisecond,
		48150 * time.Millisecond,
		112000 * time.Millisecond,
	}
	for i, off := range irregularOffsets {
		flags := proto.TCPFlagACK | proto.TCPFlagPSH
		payload := []byte("APPLICATION_DATA")
		if i == 0 {
			flags = proto.TCPFlagSYN
			payload = nil
		} else if i == 1 {
			payload = modernHello
		}
		pkt := pcap.BuildEthernetIPv4TCP(client, webServer, 54321, 443, flags, payload, 0)
		frames = append(frames, pcap.SynthFrame{Timestamp: t0.Add(off), Data: pkt})
	}

	findings := runPipelineOnFrames(t, frames)
	if len(findings) != 0 {
		t.Fatalf("expected 0 false positives on clean traffic, got %d: %+v", len(findings), findings)
	}
}

func hasRule(findings []Finding, id string) bool {
	for _, f := range findings {
		if f.RuleID == id {
			return true
		}
	}
	return false
}

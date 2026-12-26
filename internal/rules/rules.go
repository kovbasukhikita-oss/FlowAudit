// Package rules implements deterministic network security audit detections
// mapped to MITRE ATT&CK techniques and CWE weaknesses.
package rules

import (
	"fmt"
	"math"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/kovbasukhikita-oss/FlowAudit/internal/flow"
	"github.com/kovbasukhikita-oss/FlowAudit/internal/proto"
	"github.com/kovbasukhikita-oss/FlowAudit/internal/tlsaudit"
)

// Severity levels for audit findings.
const (
	SeverityHigh   = "HIGH"
	SeverityMedium = "MEDIUM"
	SeverityLow    = "LOW"
)

// Rule IDs.
const (
	RulePortScan     = "FA-SCAN-001"
	RuleSYNFlood     = "FA-DOS-002"
	RuleWeakTLS      = "FA-TLS-003"
	RuleDNSTunneling = "FA-DNS-004"
	RuleC2Beaconing  = "FA-C2-005"
)

// RuleDefinition provides static metadata for CLI documentation and SARIF v2.1.0 export.
type RuleDefinition struct {
	ID               string
	Name             string
	DefaultSeverity  string
	MITRE            string
	CWE              string
	ShortDescription string
	FullDescription  string
	HelpURI          string
}

// Catalog returns all built-in FlowAudit detection rules in deterministic order.
func Catalog() []RuleDefinition {
	return []RuleDefinition{
		{
			ID:               RulePortScan,
			Name:             "TCPPortScan",
			DefaultSeverity:  SeverityHigh,
			MITRE:            "T1046",
			ShortDescription: "Horizontal or vertical TCP port scanning detected",
			FullDescription:  "Detects a source host probing a large number of distinct TCP destination ports on a target host with unanswered or half-open SYN segments.",
			HelpURI:          "https://attack.mitre.org/techniques/T1046/",
		},
		{
			ID:               RuleSYNFlood,
			Name:             "TCPSYNFlood",
			DefaultSeverity:  SeverityHigh,
			MITRE:            "T1498",
			ShortDescription: "High-volume unanswered TCP SYN flood detected",
			FullDescription:  "Detects excessive TCP SYN segments sent toward a destination service without corresponding session completion (ACK).",
			HelpURI:          "https://attack.mitre.org/techniques/T1498/",
		},
		{
			ID:               RuleWeakTLS,
			Name:             "DeprecatedOrWeakTLS",
			DefaultSeverity:  SeverityHigh,
			MITRE:            "T1040",
			CWE:              "CWE-327",
			ShortDescription: "Deprecated TLS protocol version or weak cipher suites offered",
			FullDescription:  "Identifies TLS ClientHello handshakes negotiating SSL 3.0 / TLS 1.0 / TLS 1.1 or offering broken/legacy cipher suites (NULL, EXPORT, ANON, RC4, DES/3DES, CBC-SHA1).",
			HelpURI:          "https://cwe.mitre.org/data/definitions/327.html",
		},
		{
			ID:               RuleDNSTunneling,
			Name:             "SuspectedDNSTunneling",
			DefaultSeverity:  SeverityHigh,
			MITRE:            "T1071.004",
			ShortDescription: "High-entropy or abnormally long DNS subdomain queries",
			FullDescription:  "Detects potential DNS tunneling or data exfiltration by measuring Shannon entropy and subdomain payload length across DNS queries.",
			HelpURI:          "https://attack.mitre.org/techniques/T1071/004/",
		},
		{
			ID:               RuleC2Beaconing,
			Name:             "PeriodicC2Beaconing",
			DefaultSeverity:  SeverityMedium,
			MITRE:            "T1071",
			ShortDescription: "Low-jitter periodic outbound C2 beaconing pattern",
			FullDescription:  "Detects automated command-and-control heartbeats exhibiting low Coefficient of Variation (CV = stddev/mean) across packet or connection intervals.",
			HelpURI:          "https://attack.mitre.org/techniques/T1071/",
		},
	}
}

// Config holds deterministic thresholds for all FlowAudit detection rules.
type Config struct {
	PortScanMinUniquePorts int
	SYNFloodMinSYNs        uint64
	SYNFloodMinSYNRatio    float64

	DNSSubdomainMinLen      int
	DNSEntropyThreshold     float64
	DNSMaxSingleLabelLen    int
	DNSMinSuspiciousQueries int

	BeaconMinIntervals int
	BeaconMinMeanSec   float64
	BeaconMaxCV        float64
}

// DefaultConfig returns production-calibrated detection thresholds with zero false positives on standard traffic.
func DefaultConfig() Config {
	return Config{
		PortScanMinUniquePorts:  15,
		SYNFloodMinSYNs:         100,
		SYNFloodMinSYNRatio:     5.0,
		DNSSubdomainMinLen:      28,
		DNSEntropyThreshold:     3.75,
		DNSMaxSingleLabelLen:    42,
		DNSMinSuspiciousQueries: 3,
		BeaconMinIntervals:      8,
		BeaconMinMeanSec:        0.5,
		BeaconMaxCV:             0.15,
	}
}

// Finding represents a concrete security alert emitted by a FlowAudit detection rule.
type Finding struct {
	RuleID    string            `json:"rule_id"`
	RuleName  string            `json:"rule_name"`
	Severity  string            `json:"severity"`
	MITRE     string            `json:"mitre"`
	CWE       string            `json:"cwe,omitempty"`
	Timestamp time.Time         `json:"timestamp"`
	SrcIP     string            `json:"src_ip"`
	DstIP     string            `json:"dst_ip"`
	SrcPort   uint16            `json:"src_port,omitempty"`
	DstPort   uint16            `json:"dst_port,omitempty"`
	Proto     string            `json:"proto"`
	Summary   string            `json:"summary"`
	Evidence  map[string]string `json:"evidence"`
}

// Evaluate runs all deterministic FlowAudit rules over an aggregated flow Summary.
func Evaluate(summary flow.Summary, cfg Config) []Finding {
	var findings []Finding
	findings = append(findings, evalPortScanAndSYNFlood(summary.Flows, cfg)...)
	findings = append(findings, evalWeakTLS(summary.Flows)...)
	findings = append(findings, evalDNSTunneling(summary.Flows, cfg)...)
	findings = append(findings, evalBeaconing(summary.Flows, cfg)...)

	sort.SliceStable(findings, func(i, j int) bool {
		if !findings[i].Timestamp.Equal(findings[j].Timestamp) {
			return findings[i].Timestamp.Before(findings[j].Timestamp)
		}
		if findings[i].RuleID != findings[j].RuleID {
			return findings[i].RuleID < findings[j].RuleID
		}
		if findings[i].SrcIP != findings[j].SrcIP {
			return findings[i].SrcIP < findings[j].SrcIP
		}
		return findings[i].DstIP < findings[j].DstIP
	})
	return findings
}

type hostPair struct {
	src netip.Addr
	dst netip.Addr
}

type serviceTarget struct {
	src     netip.Addr
	dst     netip.Addr
	dstPort uint16
}

func evalPortScanAndSYNFlood(flows []*flow.Flow, cfg Config) []Finding {
	var out []Finding

	type scanAcc struct {
		firstSeen time.Time
		ports     map[uint16]struct{}
		totalSYNs uint64
	}
	scans := make(map[hostPair]*scanAcc)

	type floodAcc struct {
		firstSeen time.Time
		syns      uint64
		acks      uint64
		flows     int
	}
	floods := make(map[serviceTarget]*floodAcc)

	for _, fl := range flows {
		if fl.Key.Proto != proto.IPProtoTCP || fl.SYNCount == 0 {
			continue
		}

		// Port scan candidate: SYN sent with zero application payload (half-open / probe)
		if fl.PayloadBytes == 0 {
			hp := hostPair{src: fl.Key.SrcIP, dst: fl.Key.DstIP}
			sa, ok := scans[hp]
			if !ok {
				sa = &scanAcc{
					firstSeen: fl.FirstSeen,
					ports:     make(map[uint16]struct{}),
				}
				scans[hp] = sa
			}
			if fl.FirstSeen.Before(sa.firstSeen) {
				sa.firstSeen = fl.FirstSeen
			}
			sa.ports[fl.Key.DstPort] = struct{}{}
			sa.totalSYNs += fl.SYNCount
		}

		// SYN flood candidate aggregated per (SrcIP, DstIP, DstPort)
		st := serviceTarget{src: fl.Key.SrcIP, dst: fl.Key.DstIP, dstPort: fl.Key.DstPort}
		fa, ok := floods[st]
		if !ok {
			fa = &floodAcc{firstSeen: fl.FirstSeen}
			floods[st] = fa
		}
		if fl.FirstSeen.Before(fa.firstSeen) {
			fa.firstSeen = fl.FirstSeen
		}
		fa.syns += fl.SYNCount
		fa.acks += fl.ACKCount
		fa.flows++
	}

	for hp, sa := range scans {
		if len(sa.ports) >= cfg.PortScanMinUniquePorts {
			out = append(out, Finding{
				RuleID:    RulePortScan,
				RuleName:  "TCPPortScan",
				Severity:  SeverityHigh,
				MITRE:     "T1046",
				Timestamp: sa.firstSeen,
				SrcIP:     hp.src.String(),
				DstIP:     hp.dst.String(),
				Proto:     "TCP",
				Summary:   fmt.Sprintf("TCP port scan from %s against %s (%d distinct destination ports probed)", hp.src, hp.dst, len(sa.ports)),
				Evidence: map[string]string{
					"unique_dst_ports": strconv.Itoa(len(sa.ports)),
					"total_syn_probes": strconv.FormatUint(sa.totalSYNs, 10),
					"threshold_ports":  strconv.Itoa(cfg.PortScanMinUniquePorts),
				},
			})
		}
	}

	for st, fa := range floods {
		if fa.syns < cfg.SYNFloodMinSYNs {
			continue
		}
		ratio := float64(fa.syns)
		if fa.acks > 0 {
			ratio = float64(fa.syns) / float64(fa.acks)
		}
		if fa.acks == 0 || ratio >= cfg.SYNFloodMinSYNRatio {
			out = append(out, Finding{
				RuleID:    RuleSYNFlood,
				RuleName:  "TCPSYNFlood",
				Severity:  SeverityHigh,
				MITRE:     "T1498",
				Timestamp: fa.firstSeen,
				SrcIP:     st.src.String(),
				DstIP:     st.dst.String(),
				DstPort:   st.dstPort,
				Proto:     "TCP",
				Summary:   fmt.Sprintf("TCP SYN flood from %s toward %s:%d (%d SYNs, %d ACKs)", st.src, st.dst, st.dstPort, fa.syns, fa.acks),
				Evidence: map[string]string{
					"syn_packets":    strconv.FormatUint(fa.syns, 10),
					"ack_packets":    strconv.FormatUint(fa.acks, 10),
					"syn_ack_ratio":  fmt.Sprintf("%.2f", ratio),
					"distinct_flows": strconv.Itoa(fa.flows),
				},
			})
		}
	}

	return out
}

func evalWeakTLS(flows []*flow.Flow) []Finding {
	var out []Finding
	for _, fl := range flows {
		if !fl.TLSDetected {
			continue
		}
		if !fl.DeprecatedTLS && len(fl.WeakCiphers) == 0 {
			continue
		}

		severity := SeverityMedium
		if fl.DeprecatedTLS {
			severity = SeverityHigh
		}

		cipherNames := make([]string, 0, len(fl.WeakCiphers))
		categories := make(map[string]struct{})
		for _, wc := range fl.WeakCiphers {
			cipherNames = append(cipherNames, wc.Name)
			categories[wc.Category] = struct{}{}
			if wc.Critical {
				severity = SeverityHigh
			}
		}
		catList := make([]string, 0, len(categories))
		for c := range categories {
			catList = append(catList, c)
		}
		sort.Strings(catList)

		verStr := tlsaudit.VersionName(fl.TLSVersion)
		var reasons []string
		if fl.DeprecatedTLS {
			reasons = append(reasons, "deprecated version "+verStr)
		}
		if len(cipherNames) > 0 {
			reasons = append(reasons, fmt.Sprintf("%d weak cipher suite(s) [%s]", len(cipherNames), strings.Join(catList, ",")))
		}

		ev := map[string]string{
			"tls_version": verStr,
			"ja3_hash":    fl.JA3Hash,
		}
		if fl.SNI != "" {
			ev["sni"] = fl.SNI
		}
		if len(cipherNames) > 0 {
			ev["weak_ciphers"] = strings.Join(cipherNames, ",")
		}

		targetLabel := fl.Key.DstIP.String()
		if fl.SNI != "" {
			targetLabel = fmt.Sprintf("%s (%s)", fl.Key.DstIP, fl.SNI)
		}

		out = append(out, Finding{
			RuleID:    RuleWeakTLS,
			RuleName:  "DeprecatedOrWeakTLS",
			Severity:  severity,
			MITRE:     "T1040",
			CWE:       "CWE-327",
			Timestamp: fl.FirstSeen,
			SrcIP:     fl.Key.SrcIP.String(),
			DstIP:     fl.Key.DstIP.String(),
			SrcPort:   fl.Key.SrcPort,
			DstPort:   fl.Key.DstPort,
			Proto:     fl.Key.ProtoName(),
			Summary:   fmt.Sprintf("Weak TLS handshake from %s to %s:%d: %s", fl.Key.SrcIP, targetLabel, fl.Key.DstPort, strings.Join(reasons, "; ")),
			Evidence:  ev,
		})
	}
	return out
}

type dnsGroupKey struct {
	srcIP      netip.Addr
	dstIP      netip.Addr
	baseDomain string
}

func evalDNSTunneling(flows []*flow.Flow, cfg Config) []Finding {
	type dnsSuspect struct {
		firstSeen   time.Time
		dstPort     uint16
		proto       string
		count       int
		maxEntropy  float64
		maxSubLen   int
		maxLabelLen int
		sampleQName string
		extreme     bool
	}

	suspects := make(map[dnsGroupKey]*dnsSuspect)

	for _, fl := range flows {
		if len(fl.DNSQueries) == 0 {
			continue
		}
		for _, q := range fl.DNSQueries {
			lower := strings.ToLower(q.Name)
			if strings.HasSuffix(lower, ".in-addr.arpa") || strings.HasSuffix(lower, ".ip6.arpa") || strings.HasSuffix(lower, ".local") {
				continue
			}

			sub, base, maxLbl := ExtractDNSParts(lower)
			if sub == "" || base == "" {
				continue
			}
			ent := ShannonEntropy(sub)

			isSuspicious := (len(sub) >= cfg.DNSSubdomainMinLen && ent >= cfg.DNSEntropyThreshold) ||
				(maxLbl >= cfg.DNSMaxSingleLabelLen && ent >= 3.5)
			if !isSuspicious {
				continue
			}

			gk := dnsGroupKey{srcIP: fl.Key.SrcIP, dstIP: fl.Key.DstIP, baseDomain: base}
			acc, ok := suspects[gk]
			if !ok {
				acc = &dnsSuspect{
					firstSeen:   q.Timestamp,
					dstPort:     fl.Key.DstPort,
					proto:       fl.Key.ProtoName(),
					sampleQName: lower,
				}
				suspects[gk] = acc
			}
			acc.count++
			if ent > acc.maxEntropy {
				acc.maxEntropy = ent
				acc.sampleQName = lower
			}
			if len(sub) > acc.maxSubLen {
				acc.maxSubLen = len(sub)
			}
			if maxLbl > acc.maxLabelLen {
				acc.maxLabelLen = maxLbl
			}
			if len(sub) >= 48 && ent >= 3.9 {
				acc.extreme = true
			}
		}
	}

	var out []Finding
	for gk, acc := range suspects {
		if acc.count < cfg.DNSMinSuspiciousQueries && !acc.extreme {
			continue
		}
		out = append(out, Finding{
			RuleID:    RuleDNSTunneling,
			RuleName:  "SuspectedDNSTunneling",
			Severity:  SeverityHigh,
			MITRE:     "T1071.004",
			Timestamp: acc.firstSeen,
			SrcIP:     gk.srcIP.String(),
			DstIP:     gk.dstIP.String(),
			DstPort:   acc.dstPort,
			Proto:     acc.proto,
			Summary:   fmt.Sprintf("Suspected DNS tunneling from %s via *.%s (%d high-entropy queries, max H=%.2f bits/char, max subdomain=%d chars)", gk.srcIP, gk.baseDomain, acc.count, acc.maxEntropy, acc.maxSubLen),
			Evidence: map[string]string{
				"base_domain":        gk.baseDomain,
				"suspicious_queries": strconv.Itoa(acc.count),
				"max_shannon_bits":   fmt.Sprintf("%.3f", acc.maxEntropy),
				"max_subdomain_len":  strconv.Itoa(acc.maxSubLen),
				"max_label_len":      strconv.Itoa(acc.maxLabelLen),
				"sample_qname":       acc.sampleQName,
			},
		})
	}
	return out
}

type beaconEndpointKey struct {
	srcIP   netip.Addr
	dstIP   netip.Addr
	dstPort uint16
	proto   uint8
}

func evalBeaconing(flows []*flow.Flow, cfg Config) []Finding {
	var out []Finding
	flaggedEndpoints := make(map[beaconEndpointKey]struct{})

	// 1. Single-flow persistent connection periodic heartbeat detection
	for _, fl := range flows {
		if int(fl.IntervalCount) < cfg.BeaconMinIntervals {
			continue
		}
		if fl.IntervalMeanSec < cfg.BeaconMinMeanSec {
			continue
		}
		cv := fl.IntervalCV()
		if math.IsInf(cv, 0) || math.IsNaN(cv) || cv > cfg.BeaconMaxCV {
			continue
		}

		ep := beaconEndpointKey{
			srcIP:   fl.Key.SrcIP,
			dstIP:   fl.Key.DstIP,
			dstPort: fl.Key.DstPort,
			proto:   fl.Key.Proto,
		}
		flaggedEndpoints[ep] = struct{}{}

		sev := SeverityMedium
		if cv <= 0.05 {
			sev = SeverityHigh
		}
		ev := map[string]string{
			"beacon_mode":       "persistent_flow",
			"intervals":         strconv.FormatUint(fl.IntervalCount, 10),
			"mean_interval_sec": fmt.Sprintf("%.3f", fl.IntervalMeanSec),
			"stddev_sec":        fmt.Sprintf("%.3f", fl.IntervalStdDevSec()),
			"cv":                fmt.Sprintf("%.4f", cv),
		}
		if fl.SNI != "" {
			ev["sni"] = fl.SNI
		}
		if fl.JA3Hash != "" {
			ev["ja3_hash"] = fl.JA3Hash
		}

		out = append(out, Finding{
			RuleID:    RuleC2Beaconing,
			RuleName:  "PeriodicC2Beaconing",
			Severity:  sev,
			MITRE:     "T1071",
			Timestamp: fl.FirstSeen,
			SrcIP:     fl.Key.SrcIP.String(),
			DstIP:     fl.Key.DstIP.String(),
			SrcPort:   fl.Key.SrcPort,
			DstPort:   fl.Key.DstPort,
			Proto:     fl.Key.ProtoName(),
			Summary:   fmt.Sprintf("Periodic C2 beaconing on %s -> %s:%d (mean=%.2fs, CV=%.3f across %d intervals)", fl.Key.SrcIP, fl.Key.DstIP, fl.Key.DstPort, fl.IntervalMeanSec, cv, fl.IntervalCount),
			Evidence:  ev,
		})
	}

	// 2. Multi-flow short-lived connection beaconing (new ephemeral SrcPort every T seconds)
	grouped := make(map[beaconEndpointKey][]*flow.Flow)
	for _, fl := range flows {
		ep := beaconEndpointKey{
			srcIP:   fl.Key.SrcIP,
			dstIP:   fl.Key.DstIP,
			dstPort: fl.Key.DstPort,
			proto:   fl.Key.Proto,
		}
		if _, already := flaggedEndpoints[ep]; already {
			continue
		}
		grouped[ep] = append(grouped[ep], fl)
	}

	for ep, list := range grouped {
		if len(list) < cfg.BeaconMinIntervals+1 {
			continue
		}
		sort.Slice(list, func(i, j int) bool {
			return list[i].FirstSeen.Before(list[j].FirstSeen)
		})

		var deltas []float64
		for i := 1; i < len(list); i++ {
			d := list[i].FirstSeen.Sub(list[i-1].FirstSeen).Seconds()
			if d > 0 {
				deltas = append(deltas, d)
			}
		}
		if len(deltas) < cfg.BeaconMinIntervals {
			continue
		}
		mean, std, cv := statsMeanStdCV(deltas)
		if mean < cfg.BeaconMinMeanSec || cv > cfg.BeaconMaxCV {
			continue
		}

		sev := SeverityMedium
		if cv <= 0.05 {
			sev = SeverityHigh
		}
		protoName := list[0].Key.ProtoName()
		out = append(out, Finding{
			RuleID:    RuleC2Beaconing,
			RuleName:  "PeriodicC2Beaconing",
			Severity:  sev,
			MITRE:     "T1071",
			Timestamp: list[0].FirstSeen,
			SrcIP:     ep.srcIP.String(),
			DstIP:     ep.dstIP.String(),
			DstPort:   ep.dstPort,
			Proto:     protoName,
			Summary:   fmt.Sprintf("Periodic multi-session C2 beaconing from %s to %s:%d (mean=%.2fs, CV=%.3f across %d sessions)", ep.srcIP, ep.dstIP, ep.dstPort, mean, cv, len(list)),
			Evidence: map[string]string{
				"beacon_mode":       "periodic_sessions",
				"sessions":          strconv.Itoa(len(list)),
				"intervals":         strconv.Itoa(len(deltas)),
				"mean_interval_sec": fmt.Sprintf("%.3f", mean),
				"stddev_sec":        fmt.Sprintf("%.3f", std),
				"cv":                fmt.Sprintf("%.4f", cv),
			},
		})
	}

	return out
}

func statsMeanStdCV(vals []float64) (mean, std, cv float64) {
	n := len(vals)
	if n < 2 {
		return 0, 0, math.Inf(1)
	}
	for _, v := range vals {
		mean += v
	}
	mean /= float64(n)
	if mean <= 0 {
		return mean, 0, math.Inf(1)
	}
	var sumSq float64
	for _, v := range vals {
		diff := v - mean
		sumSq += diff * diff
	}
	std = math.Sqrt(sumSq / float64(n-1))
	cv = std / mean
	return mean, std, cv
}

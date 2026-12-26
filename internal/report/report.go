// Package report formats FlowAudit capture telemetry and rule findings into
// human-readable CLI tables, structured JSON, compact JSON summaries, and OASIS SARIF v2.1.0.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"math"
	"path/filepath"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/kovbasukhikita-oss/FlowAudit/internal/flow"
	"github.com/kovbasukhikita-oss/FlowAudit/internal/rules"
	"github.com/kovbasukhikita-oss/FlowAudit/internal/tlsaudit"
)

// Format constants supported by FlowAudit.
const (
	FormatTable = "table"
	FormatJSON  = "json"
	FormatSARIF = "sarif"
)

// TLSRecord summarizes passive TLS ClientHello attributes observed on a flow.
type TLSRecord struct {
	Src         string   `json:"src"`
	Dst         string   `json:"dst"`
	Version     string   `json:"version"`
	SNI         string   `json:"sni,omitempty"`
	JA3Hash     string   `json:"ja3_hash"`
	JA3String   string   `json:"ja3_string"`
	WeakCiphers []string `json:"weak_ciphers,omitempty"`
}

// FlowRecord provides a serializable view of an aggregated 5-tuple flow.
type FlowRecord struct {
	SrcIP         string  `json:"src_ip"`
	SrcPort       uint16  `json:"src_port,omitempty"`
	DstIP         string  `json:"dst_ip"`
	DstPort       uint16  `json:"dst_port,omitempty"`
	Proto         string  `json:"proto"`
	Packets       uint64  `json:"packets"`
	Bytes         uint64  `json:"bytes"`
	PayloadBytes  uint64  `json:"payload_bytes"`
	SYNCount      uint64  `json:"syn_count,omitempty"`
	ACKCount      uint64  `json:"ack_count,omitempty"`
	RSTCount      uint64  `json:"rst_count,omitempty"`
	DNSQueryCount uint64  `json:"dns_query_count,omitempty"`
	TLSVersion    string  `json:"tls_version,omitempty"`
	SNI           string  `json:"sni,omitempty"`
	JA3Hash       string  `json:"ja3_hash,omitempty"`
	MeanIATSec    float64 `json:"mean_iat_sec,omitempty"`
	IATCV         float64 `json:"iat_cv,omitempty"`
}

// SummaryMetrics holds capture-level and performance metrics.
type SummaryMetrics struct {
	ToolVersion      string   `json:"tool_version"`
	InputFile        string   `json:"input_file"`
	Format           string   `json:"capture_format"`
	FileSizeBytes    int64    `json:"file_size_bytes"`
	DurationMS       float64  `json:"processing_ms"`
	PacketsPerSec    float64  `json:"packets_per_sec"`
	MBPerSec         float64  `json:"mb_per_sec"`
	TotalPackets     uint64   `json:"total_packets"`
	TotalBytes       uint64   `json:"total_bytes"`
	IPPackets        uint64   `json:"ip_packets"`
	NonIPPackets     uint64   `json:"non_ip_packets"`
	MalformedPackets uint64   `json:"malformed_packets"`
	TotalFlows       int      `json:"total_flows"`
	TLSFlows         int      `json:"tls_flows"`
	DistinctSNIs     []string `json:"distinct_snis"`
	DistinctJA3s     []string `json:"distinct_ja3s"`
	FindingsCount    int      `json:"findings_count"`
	CaptureStart     string   `json:"capture_start,omitempty"`
	CaptureEnd       string   `json:"capture_end,omitempty"`
}

// AuditReport is the complete report structure emitted by FlowAudit.
type AuditReport struct {
	Summary      SummaryMetrics  `json:"summary"`
	Findings     []rules.Finding `json:"findings"`
	TLSInventory []TLSRecord     `json:"tls_inventory"`
	Flows        []FlowRecord    `json:"flows"`
}

// Build constructs an AuditReport from raw flow telemetry, evaluated findings, and runtime metrics.
func Build(toolVersion, inputPath string, fileSize int64, elapsed time.Duration, sum flow.Summary, findings []rules.Finding) AuditReport {
	durMS := float64(elapsed.Microseconds()) / 1000.0
	if durMS <= 0 {
		durMS = 0.001
	}
	durSec := elapsed.Seconds()
	if durSec <= 0 {
		durSec = 1e-6
	}

	pps := float64(sum.TotalPackets) / durSec
	mbps := (float64(fileSize) / (1024.0 * 1024.0)) / durSec

	sniSet := make(map[string]struct{})
	ja3Set := make(map[string]struct{})
	tlsRecords := make([]TLSRecord, 0)
	flowRecords := make([]FlowRecord, 0, len(sum.Flows))
	tlsCount := 0

	for _, fl := range sum.Flows {
		var cvVal float64
		if c := fl.IntervalCV(); !math.IsInf(c, 0) && !math.IsNaN(c) {
			cvVal = math.Round(c*10000) / 10000
		}
		fr := FlowRecord{
			SrcIP:         fl.Key.SrcIP.String(),
			SrcPort:       fl.Key.SrcPort,
			DstIP:         fl.Key.DstIP.String(),
			DstPort:       fl.Key.DstPort,
			Proto:         fl.Key.ProtoName(),
			Packets:       fl.Packets,
			Bytes:         fl.Bytes,
			PayloadBytes:  fl.PayloadBytes,
			SYNCount:      fl.SYNCount,
			ACKCount:      fl.ACKCount,
			RSTCount:      fl.RSTCount,
			DNSQueryCount: fl.DNSQueryCount,
			MeanIATSec:    math.Round(fl.IntervalMeanSec*10000) / 10000,
			IATCV:         cvVal,
		}

		if fl.TLSDetected {
			tlsCount++
			verStr := tlsaudit.VersionName(fl.TLSVersion)
			fr.TLSVersion = verStr
			fr.SNI = fl.SNI
			fr.JA3Hash = fl.JA3Hash
			if fl.SNI != "" {
				sniSet[fl.SNI] = struct{}{}
			}
			if fl.JA3Hash != "" {
				ja3Set[fl.JA3Hash] = struct{}{}
			}
			weakNames := make([]string, 0, len(fl.WeakCiphers))
			for _, wc := range fl.WeakCiphers {
				weakNames = append(weakNames, wc.Name)
			}
			tlsRecords = append(tlsRecords, TLSRecord{
				Src:         fmt.Sprintf("%s:%d", fl.Key.SrcIP, fl.Key.SrcPort),
				Dst:         fmt.Sprintf("%s:%d", fl.Key.DstIP, fl.Key.DstPort),
				Version:     verStr,
				SNI:         fl.SNI,
				JA3Hash:     fl.JA3Hash,
				JA3String:   fl.JA3String,
				WeakCiphers: weakNames,
			})
		}
		flowRecords = append(flowRecords, fr)
	}

	snis := sortedKeys(sniSet)
	ja3s := sortedKeys(ja3Set)

	if findings == nil {
		findings = []rules.Finding{}
	}

	metrics := SummaryMetrics{
		ToolVersion:      toolVersion,
		InputFile:        filepath.ToSlash(inputPath),
		Format:           string(sum.Format),
		FileSizeBytes:    fileSize,
		DurationMS:       math.Round(durMS*1000) / 1000,
		PacketsPerSec:    math.Round(pps*100) / 100,
		MBPerSec:         math.Round(mbps*100) / 100,
		TotalPackets:     sum.TotalPackets,
		TotalBytes:       sum.TotalBytes,
		IPPackets:        sum.IPPackets,
		NonIPPackets:     sum.NonIPPackets,
		MalformedPackets: sum.MalformedPackets,
		TotalFlows:       len(sum.Flows),
		TLSFlows:         tlsCount,
		DistinctSNIs:     snis,
		DistinctJA3s:     ja3s,
		FindingsCount:    len(findings),
	}
	if !sum.FirstTimestamp.IsZero() {
		metrics.CaptureStart = sum.FirstTimestamp.UTC().Format(time.RFC3339Nano)
	}
	if !sum.LastTimestamp.IsZero() {
		metrics.CaptureEnd = sum.LastTimestamp.UTC().Format(time.RFC3339Nano)
	}

	return AuditReport{
		Summary:      metrics,
		Findings:     findings,
		TLSInventory: tlsRecords,
		Flows:        flowRecords,
	}
}

// Render writes the AuditReport in the requested format ("table", "json", or "sarif").
func Render(w io.Writer, format string, rep AuditReport) error {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case FormatTable:
		return RenderTable(w, rep)
	case FormatJSON:
		return RenderJSON(w, rep)
	case FormatSARIF:
		return RenderSARIF(w, rep)
	default:
		return fmt.Errorf("unsupported output format %q (expected table, json, or sarif)", format)
	}
}

// RenderJSON writes an indented machine-readable JSON representation of rep.
func RenderJSON(w io.Writer, rep AuditReport) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(rep)
}

// CompactSummaryJSON returns a single-line JSON string summarizing metrics and finding counts.
func CompactSummaryJSON(rep AuditReport) (string, error) {
	raw, err := json.Marshal(rep.Summary)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

// RenderTable writes a human-readable CLI audit report to w.
func RenderTable(w io.Writer, rep AuditReport) error {
	s := rep.Summary
	fmt.Fprintf(w, "================================================================================\n")
	fmt.Fprintf(w, " FlowAudit v%s — Offline Network Capture Security Report\n", s.ToolVersion)
	fmt.Fprintf(w, "================================================================================\n")
	fmt.Fprintf(w, " Input File     : %s (%s, %d bytes)\n", s.InputFile, strings.ToUpper(s.Format), s.FileSizeBytes)
	fmt.Fprintf(w, " Packets        : %d total (%d IP, %d non-IP, %d malformed)\n", s.TotalPackets, s.IPPackets, s.NonIPPackets, s.MalformedPackets)
	fmt.Fprintf(w, " 5-Tuple Flows  : %d total (%d TLS ClientHello, %d SNIs, %d JA3 hashes)\n", s.TotalFlows, s.TLSFlows, len(s.DistinctSNIs), len(s.DistinctJA3s))
	fmt.Fprintf(w, " Performance    : %.3f ms (%.0f pkt/s, %.2f MB/s)\n", s.DurationMS, s.PacketsPerSec, s.MBPerSec)
	fmt.Fprintf(w, " Alerts Raised  : %d\n", s.FindingsCount)
	fmt.Fprintf(w, "--------------------------------------------------------------------------------\n")

	if len(rep.TLSInventory) > 0 {
		fmt.Fprintf(w, "\n[Passive TLS ClientHello / JA3 Inventory]\n")
		tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "CLIENT\tSERVER\tVERSION\tSNI\tJA3_MD5")
		limit := len(rep.TLSInventory)
		if limit > 25 {
			limit = 25
		}
		for _, t := range rep.TLSInventory[:limit] {
			sni := t.SNI
			if sni == "" {
				sni = "-"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", t.Src, t.Dst, t.Version, sni, t.JA3Hash)
		}
		if err := tw.Flush(); err != nil {
			return err
		}
		if len(rep.TLSInventory) > limit {
			fmt.Fprintf(w, "... (%d additional TLS handshakes omitted; use --format json for full inventory)\n", len(rep.TLSInventory)-limit)
		}
	}

	fmt.Fprintf(w, "\n[Security Audit Findings]\n")
	if len(rep.Findings) == 0 {
		fmt.Fprintf(w, "No security findings detected (0 alerts).\n")
		return nil
	}

	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "SEVERITY\tRULE_ID\tMITRE\tFLOW\tSUMMARY")
	for _, f := range rep.Findings {
		src := f.SrcIP
		if f.SrcPort != 0 {
			src = fmt.Sprintf("%s:%d", f.SrcIP, f.SrcPort)
		}
		dst := f.DstIP
		if f.DstPort != 0 {
			dst = fmt.Sprintf("%s:%d", f.DstIP, f.DstPort)
		}
		mitre := f.MITRE
		if f.CWE != "" {
			mitre = fmt.Sprintf("%s/%s", f.MITRE, f.CWE)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s -> %s (%s)\t%s\n",
			f.Severity, f.RuleID, mitre, src, dst, f.Proto, f.Summary)
	}
	return tw.Flush()
}

func sortedKeys(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

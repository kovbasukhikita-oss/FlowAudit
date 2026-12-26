package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/kovbasukhikita-oss/FlowAudit/internal/flow"
	"github.com/kovbasukhikita-oss/FlowAudit/internal/pcap"
	"github.com/kovbasukhikita-oss/FlowAudit/internal/rules"
)

func sampleAuditReport() AuditReport {
	sum := flow.Summary{
		Format:       pcap.FormatPCAP,
		TotalPackets: 42,
		TotalBytes:   4096,
		IPPackets:    42,
	}
	findings := []rules.Finding{
		{
			RuleID:    rules.RuleWeakTLS,
			RuleName:  "DeprecatedOrWeakTLS",
			Severity:  rules.SeverityHigh,
			MITRE:     "T1040",
			CWE:       "CWE-327",
			Timestamp: time.Date(2026, 8, 1, 12, 0, 0, 0, time.UTC),
			SrcIP:     "10.0.0.12",
			DstIP:     "192.0.2.50",
			SrcPort:   50123,
			DstPort:   443,
			Proto:     "TCP",
			Summary:   "Weak TLS handshake from 10.0.0.12 to 192.0.2.50:443: deprecated version TLS 1.0",
			Evidence:  map[string]string{"tls_version": "TLS 1.0"},
		},
	}
	return Build("1.0.0", "samples/test.pcap", 4500, 1250*time.Microsecond, sum, findings)
}

func TestRenderTableJSONAndSARIF(t *testing.T) {
	rep := sampleAuditReport()

	// 1. Table format
	var tbl bytes.Buffer
	if err := Render(&tbl, FormatTable, rep); err != nil {
		t.Fatalf("RenderTable failed: %v", err)
	}
	if !strings.Contains(tbl.String(), "FA-TLS-003") || !strings.Contains(tbl.String(), "T1040/CWE-327") {
		t.Fatalf("table output missing finding metadata:\n%s", tbl.String())
	}

	// 2. JSON format
	var js bytes.Buffer
	if err := Render(&js, FormatJSON, rep); err != nil {
		t.Fatalf("RenderJSON failed: %v", err)
	}
	var parsed AuditReport
	if err := json.Unmarshal(js.Bytes(), &parsed); err != nil {
		t.Fatalf("invalid JSON output: %v", err)
	}
	if parsed.Summary.TotalPackets != 42 || len(parsed.Findings) != 1 {
		t.Fatalf("unexpected decoded JSON report: %+v", parsed)
	}

	// 3. OASIS SARIF v2.1.0 format
	var sarifBuf bytes.Buffer
	if err := Render(&sarifBuf, FormatSARIF, rep); err != nil {
		t.Fatalf("RenderSARIF failed: %v", err)
	}
	var rawSARIF map[string]any
	if err := json.Unmarshal(sarifBuf.Bytes(), &rawSARIF); err != nil {
		t.Fatalf("invalid SARIF JSON: %v", err)
	}
	if rawSARIF["version"] != "2.1.0" {
		t.Fatalf("got SARIF version %v, want 2.1.0", rawSARIF["version"])
	}
	runs, ok := rawSARIF["runs"].([]any)
	if !ok || len(runs) != 1 {
		t.Fatalf("expected 1 SARIF run, got %v", rawSARIF["runs"])
	}
	run0 := runs[0].(map[string]any)
	driver := run0["tool"].(map[string]any)["driver"].(map[string]any)
	sarifRules := driver["rules"].([]any)
	sarifResults := run0["results"].([]any)
	if len(sarifRules) != len(rules.Catalog()) {
		t.Fatalf("got %d SARIF rules, want %d", len(sarifRules), len(rules.Catalog()))
	}
	if len(sarifResults) != 1 {
		t.Fatalf("got %d SARIF results, want 1", len(sarifResults))
	}
	res0 := sarifResults[0].(map[string]any)
	if res0["ruleId"] != rules.RuleWeakTLS || res0["level"] != "error" {
		t.Fatalf("unexpected SARIF result: %+v", res0)
	}
}

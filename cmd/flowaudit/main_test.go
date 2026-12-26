package main

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kovbasukhikita-oss/FlowAudit/internal/pcap"
	"github.com/kovbasukhikita-oss/FlowAudit/internal/proto"
	"github.com/kovbasukhikita-oss/FlowAudit/internal/report"
	"github.com/kovbasukhikita-oss/FlowAudit/internal/tlsaudit"
)

func buildTestCaptureFile(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "scenario.pcap")

	src := netip.MustParseAddr("10.50.0.10")
	dst := netip.MustParseAddr("172.16.10.20")
	t0 := time.Date(2026, 9, 1, 8, 0, 0, 0, time.UTC)

	weakHello := tlsaudit.BuildClientHelloRecord(tlsaudit.ClientHelloSpec{
		RecordVersion: tlsaudit.VersionTLS10,
		ClientVersion: tlsaudit.VersionTLS10,
		CipherSuites:  []uint16{0x0005}, // RC4
		SNI:           "insecure.corp.local",
	})
	pkt := pcap.BuildEthernetIPv4TCP(src, dst, 45001, 443, proto.TCPFlagPSH|proto.TCPFlagACK, weakHello, 0)
	if err := pcap.WritePCAPFile(path, []pcap.SynthFrame{{Timestamp: t0, Data: pkt}}); err != nil {
		t.Fatalf("WritePCAPFile: %v", err)
	}
	return path
}

func TestCLIFlagsVersionAndHelp(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := run([]string{"--version"}, &out, &errBuf); code != exitOK {
		t.Fatalf("--version exit=%d, stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "flowaudit v1.0.0") {
		t.Fatalf("unexpected version output: %q", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--help"}, &out, &errBuf); code != exitOK {
		t.Fatalf("--help exit=%d", code)
	}
	if !strings.Contains(out.String(), "--input") || !strings.Contains(out.String(), "--format") {
		t.Fatalf("help output missing expected flags:\n%s", out.String())
	}
}

func TestCLIErrorHandlingCleanExitCodes(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := run([]string{"--format", "json"}, &out, &errBuf); code != exitUsage {
		t.Fatalf("missing --input: got exit %d, want %d", code, exitUsage)
	}

	pcapPath := buildTestCaptureFile(t)
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--input", pcapPath, "--format", "xml"}, &out, &errBuf); code != exitUsage {
		t.Fatalf("invalid --format: got exit %d, want %d", code, exitUsage)
	}

	badFile := filepath.Join(t.TempDir(), "corrupt.pcap")
	if err := os.WriteFile(badFile, []byte("NOT_A_VALID_PCAP"), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--input", badFile}, &out, &errBuf); code != exitRunError {
		t.Fatalf("corrupt PCAP: got exit %d, want %d", code, exitRunError)
	}
	if strings.Contains(errBuf.String(), "goroutine ") || strings.Contains(errBuf.String(), "panic") {
		t.Fatalf("error output must not contain stack traces: %s", errBuf.String())
	}
}

func TestCLISARIFFileExportAndJSONSummary(t *testing.T) {
	pcapPath := buildTestCaptureFile(t)
	sarifOut := filepath.Join(t.TempDir(), "audit.sarif")

	var out, errBuf bytes.Buffer
	code := run([]string{
		"--input", pcapPath,
		"--format", "sarif",
		"--output", sarifOut,
		"--json-summary",
	}, &out, &errBuf)
	if code != exitOK {
		t.Fatalf("CLI run failed (exit=%d): stderr=%s", code, errBuf.String())
	}

	// Verify stdout contains valid 1-line JSON summary
	var summary report.SummaryMetrics
	if err := json.Unmarshal(out.Bytes(), &summary); err != nil {
		t.Fatalf("invalid --json-summary stdout %q: %v", out.String(), err)
	}
	if summary.FindingsCount != 1 || summary.TLSFlows != 1 {
		t.Fatalf("unexpected summary metrics: %+v", summary)
	}

	// Verify written SARIF v2.1.0 file
	sarifBytes, err := os.ReadFile(sarifOut)
	if err != nil {
		t.Fatalf("ReadFile SARIF: %v", err)
	}
	var sarifDoc map[string]any
	if err := json.Unmarshal(sarifBytes, &sarifDoc); err != nil {
		t.Fatalf("invalid SARIF file JSON: %v", err)
	}
	if sarifDoc["version"] != "2.1.0" {
		t.Fatalf("unexpected SARIF version: %v", sarifDoc["version"])
	}
}

package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/kovbasukhikita-oss/FlowAudit/internal/flow"
	"github.com/kovbasukhikita-oss/FlowAudit/internal/pcap"
	"github.com/kovbasukhikita-oss/FlowAudit/internal/report"
	"github.com/kovbasukhikita-oss/FlowAudit/internal/rules"
)

const version = "1.0.0"

const (
	exitOK       = 0
	exitRunError = 1
	exitUsage    = 2
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("flowaudit", flag.ContinueOnError)
	fs.SetOutput(stderr)

	inputPath := fs.String("input", "", "Path to local .pcap or .pcapng capture file (required)")
	format := fs.String("format", report.FormatTable, "Report output format: table, json, or sarif")
	outputPath := fs.String("output", "", "Optional destination file path for the generated report")
	jsonSummary := fs.Bool("json-summary", false, "Emit a single-line compact JSON telemetry summary")
	showVersion := fs.Bool("version", false, "Print FlowAudit version and exit")

	fs.Usage = func() {
		out := fs.Output()
		fmt.Fprintf(out, "FlowAudit v%s — Air-Gapped Offline PCAP/PCAPNG Security Auditor\n\n", version)
		fmt.Fprintf(out, "Usage:\n  flowaudit --input <capture.pcap|capture.pcapng> [--format table|json|sarif] [--output report.out] [--json-summary]\n\nFlags:\n")
		fs.PrintDefaults()
	}

	// Support explicit -h / --help returning exit code 0 cleanly.
	for _, a := range args {
		if a == "-h" || a == "--help" || a == "-help" {
			fs.SetOutput(stdout)
			fs.Usage()
			return exitOK
		}
	}

	if err := fs.Parse(args); err != nil {
		return exitUsage
	}

	if *showVersion {
		fmt.Fprintf(stdout, "flowaudit v%s\n", version)
		return exitOK
	}

	if len(args) == 0 {
		fs.SetOutput(stdout)
		fs.Usage()
		return exitOK
	}

	if strings.TrimSpace(*inputPath) == "" {
		fmt.Fprintln(stderr, "error: --input <file.pcap|file.pcapng> is required")
		return exitUsage
	}

	normFormat := strings.ToLower(strings.TrimSpace(*format))
	if normFormat != report.FormatTable && normFormat != report.FormatJSON && normFormat != report.FormatSARIF {
		fmt.Fprintf(stderr, "error: unsupported --format %q (valid choices: table, json, sarif)\n", *format)
		return exitUsage
	}

	stat, err := os.Stat(*inputPath)
	if err != nil {
		fmt.Fprintf(stderr, "error: cannot access input capture: %v\n", cleanPathError(err))
		return exitRunError
	}
	if stat.IsDir() {
		fmt.Fprintf(stderr, "error: --input path %q is a directory, expected a .pcap or .pcapng file\n", *inputPath)
		return exitRunError
	}

	start := time.Now()
	reader, err := pcap.Open(*inputPath)
	if err != nil {
		fmt.Fprintf(stderr, "error: invalid capture file %q: %v\n", *inputPath, err)
		return exitRunError
	}
	defer reader.Close()

	summary, err := flow.IngestReader(reader)
	if err != nil {
		fmt.Fprintf(stderr, "error: failed while reading capture %q: %v\n", *inputPath, err)
		return exitRunError
	}

	findings := rules.Evaluate(summary, rules.DefaultConfig())
	elapsed := time.Since(start)
	auditRep := report.Build(version, *inputPath, stat.Size(), elapsed, summary, findings)

	if strings.TrimSpace(*outputPath) != "" {
		outFile, err := os.OpenFile(*outputPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			fmt.Fprintf(stderr, "error: cannot write output file %q: %v\n", *outputPath, cleanPathError(err))
			return exitRunError
		}
		renderErr := report.Render(outFile, normFormat, auditRep)
		closeErr := outFile.Close()
		if renderErr != nil {
			fmt.Fprintf(stderr, "error: failed rendering report: %v\n", renderErr)
			return exitRunError
		}
		if closeErr != nil {
			fmt.Fprintf(stderr, "error: failed closing output file: %v\n", closeErr)
			return exitRunError
		}
		if *jsonSummary {
			line, err := report.CompactSummaryJSON(auditRep)
			if err != nil {
				fmt.Fprintf(stderr, "error: failed encoding json summary: %v\n", err)
				return exitRunError
			}
			fmt.Fprintln(stdout, line)
		}
		return exitOK
	}

	if *jsonSummary && normFormat == report.FormatTable {
		if err := report.Render(stdout, normFormat, auditRep); err != nil {
			fmt.Fprintf(stderr, "error: failed rendering report: %v\n", err)
			return exitRunError
		}
		line, err := report.CompactSummaryJSON(auditRep)
		if err != nil {
			fmt.Fprintf(stderr, "error: failed encoding json summary: %v\n", err)
			return exitRunError
		}
		fmt.Fprintln(stdout, line)
		return exitOK
	}

	if *jsonSummary && (normFormat == report.FormatJSON || normFormat == report.FormatSARIF) {
		// Emit primary structured document to stdout and compact summary to stderr so stdout remains valid JSON/SARIF.
		if err := report.Render(stdout, normFormat, auditRep); err != nil {
			fmt.Fprintf(stderr, "error: failed rendering report: %v\n", err)
			return exitRunError
		}
		if line, err := report.CompactSummaryJSON(auditRep); err == nil {
			fmt.Fprintln(stderr, line)
		}
		return exitOK
	}

	if err := report.Render(stdout, normFormat, auditRep); err != nil {
		fmt.Fprintf(stderr, "error: failed rendering report: %v\n", err)
		return exitRunError
	}
	return exitOK
}

func cleanPathError(err error) error {
	var pe *os.PathError
	if errors.As(err, &pe) {
		return fmt.Errorf("%s: %w", pe.Path, pe.Err)
	}
	return err
}

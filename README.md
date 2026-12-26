# FlowAudit

[![FlowAudit CI](https://github.com/kovbasukhikita-oss/FlowAudit/actions/workflows/ci.yml/badge.svg)](https://github.com/kovbasukhikita-oss/FlowAudit/actions/workflows/ci.yml)
![Go 1.22+](https://img.shields.io/badge/Go-1.22%2B-00ADD8?logo=go)
![Zero Dependencies](https://img.shields.io/badge/dependencies-0%20external-success)
![Air-Gapped](https://img.shields.io/badge/mode-100%25%20Air--Gapped-blue)
![SARIF v2.1.0](https://img.shields.io/badge/OASIS-SARIF%20v2.1.0-purple)

**FlowAudit** is a deterministic, strictly air-gapped offline network capture security auditor for `.pcap` and `.pcapng` files written in pure Go using **zero external dependencies** (Go standard library only).

Designed for defensive blue-team triage, incident response, and CI security gates, FlowAudit passively decodes L2–L4 headers, DNS questions, and TLS `ClientHello` handshakes (including SNI and JA3 MD5 fingerprints), aggregates 5-tuple flow telemetry, and detects network threats mapped to **MITRE ATT&CK** and **CWE**.

---

## Security & White-Hat Guarantees

- **100% Passive & Offline:** Reads local `.pcap` and `.pcapng` files only. No live interface capture, no raw sockets, no packet injection, and no outbound network requests.
- **Zero External Go Modules:** `go.mod` contains zero `require` directives — eliminating third-party supply-chain risk.
- **Enforced Air-Gap Gate:** `scripts/check_gate.py` statically audits the codebase on every commit to reject `net`, `net/http`, `os/exec`, `syscall`, `net.Dial*`, `net.Listen*`, `syscall.Socket`, and non-stdlib imports (allowing pure value-type `net/netip`).
- **Memory-Safe Binary Parsing:** Every protocol frame is decoded explicitly via `encoding/binary` with strict bounds validation, allocation caps, and RFC 1035 DNS pointer-loop protection.

---

## Architecture Pipeline

```text
  Local Capture (.pcap / .pcapng)
                 │
                 ▼
  ┌──────────────────────────────┐
  │        internal/pcap         │  Classic PCAP (LE/BE, us/ns) & PCAPNG (SHB/IDB/EPB/SPB)
  └──────────────┬───────────────┘
                 │
                 ▼
  ┌──────────────────────────────┐
  │        internal/proto        │  Ethernet + 802.1Q VLAN -> IPv4/IPv6 -> TCP/UDP -> DNS
  └──────────────┬───────────────┘
                 │
                 ▼
  ┌──────────────────────────────┐
  │      internal/tlsaudit       │  Passive TLS ClientHello, SNI, GREASE filter, JA3 MD5
  └──────────────┬───────────────┘
                 │
                 ▼
  ┌──────────────────────────────┐
  │        internal/flow         │  5-Tuple Flow Tracker + Welford Online IAT Mean/StdDev/CV
  └──────────────┬───────────────┘
                 │
                 ▼
  ┌──────────────────────────────┐
  │        internal/rules        │  Deterministic MITRE ATT&CK & CWE Security Detections
  └──────────────┬───────────────┘
                 │
                 ▼
  ┌──────────────────────────────┐
  │       internal/report        │  CLI Table  │  Structured JSON  │  OASIS SARIF v2.1.0
  └──────────────────────────────┘
```

---

## Quick Start

### Build & Run Locally (Go 1.22+)

```bash
# Build static binary
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o flowaudit ./cmd/flowaudit

# Human-readable CLI audit table
./flowaudit --input capture.pcap

# Machine-readable JSON report written to disk + compact 1-line summary on stdout
./flowaudit --input capture.pcapng --format json --output report.json --json-summary

# OASIS SARIF v2.1.0 export for GitHub Code Scanning / SIEM ingestion
./flowaudit --input capture.pcap --format sarif --output findings.sarif
```

### Run via Multi-Stage Scratch Docker Image

```bash
docker build -t flowaudit:1.0.0 .

# Mount local capture directory read-only (:ro) with networking disabled (--network none)
docker run --rm --network none -v "$(pwd)/captures:/captures:ro" \
  flowaudit:1.0.0 --input /captures/sample.pcap --format table
```

### CLI Flags & Exit Codes

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--input` | *(required)* | Path to local `.pcap` or `.pcapng` capture file |
| `--format` | `table` | Output format: `table`, `json`, or `sarif` (OASIS SARIF v2.1.0) |
| `--output` | *(stdout)* | Optional file path to write the rendered report |
| `--json-summary` | `false` | Emit a compact single-line JSON telemetry summary |
| `--version` | `false` | Print `flowaudit v1.0.0` and exit |

- **Exit `0`**: Capture audited cleanly (or `--help` / `--version`).
- **Exit `1`**: I/O failure or corrupt/unreadable capture file (clean message, no stack trace).
- **Exit `2`**: Invalid CLI flags or unsupported format.

---

## Built-In Detection Rules

| Rule ID | Name | Severity | MITRE / CWE | Detection Logic & Default Thresholds |
| :--- | :--- | :--- | :--- | :--- |
| `FA-SCAN-001` | `TCPPortScan` | `HIGH` | `T1046` | Source host sends zero-payload TCP SYN probes to `>= 15` distinct destination ports on a target host. |
| `FA-DOS-002` | `TCPSYNFlood` | `HIGH` | `T1498` | Source floods a target service `(DstIP, DstPort)` with `>= 100` TCP SYNs and `SYN/ACK >= 5.0` (or `0` ACKs). |
| `FA-TLS-003` | `DeprecatedOrWeakTLS` | `HIGH` / `MEDIUM` | `T1040` / `CWE-327` | TLS `ClientHello` negotiates `SSL 3.0`, `TLS 1.0`, or `TLS 1.1`, or offers `NULL`, `EXPORT`, `ANON`, `RC4`, `DES/3DES`, or legacy `CBC-SHA1` cipher suites. |
| `FA-DNS-004` | `SuspectedDNSTunneling` | `HIGH` | `T1071.004` | High Shannon entropy (`H >= 3.75` bits/char with subdomain `>= 28` chars, or single label `>= 42` chars with `H >= 3.50`) across `>= 3` queries to a base domain (or `1` extreme payload `>= 48` chars, `H >= 3.90`). |
| `FA-C2-005` | `PeriodicC2Beaconing` | `HIGH` / `MEDIUM` | `T1071` | Low inter-arrival jitter (`CV = stddev/mean <= 0.15`, `mean >= 0.5s`) across `>= 8` intervals on a persistent flow or across periodic short-lived sessions. |

---

## Real-World PCAP & 100k-Packet Benchmark Evaluation

Evaluated on Windows 11 (`AMD64`, 8 logical cores, Go `1.27.5` static binary `CGO_ENABLED=0`) across upstream Wireshark public sample captures and a reproducible 100,000-packet mixed enterprise + threat benchmark (median of 7 runs):

| Capture File | Format | Size | Packets | Flows | Time (ms) | Throughput (pkt/s) | Throughput (MB/s) | SNI / JA3 Extracted | Rule Findings |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- | :--- |
| `wireshark_dns_mdns.pcap` | PCAP | 71.2 KB | 587 | 183 | 0.542 | 1,083,026 | 128.20 | 1 SNI (`*.immedia-semi.com`), 1 JA3 | 1 (`FA-TLS-003` MEDIUM) |
| `wireshark_fortigate_tls.pcapng` | PCAPNG | 13.0 KB | 45 | 2 | 0.502 | 89,641 | 25.38 | 0 SNI, 0 JA3 *(split 1460B ClientHello)* | 0 (clean) |
| `wireshark_tls_renegotiation.pcap` | PCAP | 12.6 KB | 53 | 2 | 0.503 | 105,368 | 24.52 | 0 SNI, 1 JA3 (`4ca5b7a4...`) | 1 (`FA-TLS-003` MEDIUM) |
| `wireshark_tls13_rfc8446.pcap` | PCAP | 4.1 KB | 13 | 4 | 0.502 | 25,896 | 7.90 | 0 SNI, 2 JA3 (`25bd5fc6...`, `7ed44a80...`) | 2 (`FA-TLS-003` HIGH: 3DES/CBC) |
| `synth_benchmark_100k.pcap` | PCAP | 10.99 MB | 100,000 | 573 | 40.149 | 2,490,722 | 273.62 | 2 SNIs, 2 JA3s (501 TLS flows) | 4 (`SCAN`, `TLS`, `DNS`, `C2`) |

See [docs/REAL_WORLD_EVALUATION.md](docs/REAL_WORLD_EVALUATION.md) for full methodology, SHA-256 checksums, and architectural trade-offs, and [docs/INTERVIEW_NOTES.md](docs/INTERVIEW_NOTES.md) for byte-level protocol dissection notes.

---

## Development & Quality Gate

Run the unified verification suite (dependency audit, forbidden import scan, `gofmt`, `go vet`, `go test -race ./...`, static binary build, and `--help` smoke test):

```bash
python scripts/check_gate.py
```

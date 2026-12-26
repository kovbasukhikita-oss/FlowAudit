# FlowAudit Architecture

## Overview

`FlowAudit` is a deterministic, air-gapped offline network capture auditor written in pure Go (standard library only, 0 external dependencies). It reads `.pcap` and `.pcapng` files, decodes L2–L4 headers plus DNS and TLS `ClientHello` metadata, aggregates 5-tuple bidirectional/unidirectional flow statistics, evaluates deterministic security rules mapped to MITRE ATT&CK / CWE, and exports findings to CLI tables, JSON, or OASIS SARIF v2.1.0.

## Processing Pipeline

```text
Local .pcap / .pcapng
        │
        ▼
[ internal/pcap ]      Auto-detects PCAP (LE/BE, us/ns) & PCAPNG (SHB/IDB/EPB)
        │
        ▼
[ internal/proto ]     Decodes Ethernet + 802.1Q VLAN -> IPv4/IPv6 -> TCP/UDP -> DNS
        │
        ▼
[ internal/tlsaudit ]  Extracts TLS Record + ClientHello (Versions, Ciphers, SNI, JA3)
        │
        ▼
[ internal/flow ]      Tracks 5-tuple flows, packet/byte counters, TCP flags, IATs, SNI/JA3
        │
        ▼
[ internal/rules ]     Evaluates MITRE ATT&CK / CWE rules (Port Scan, Weak TLS, DNS Tunnel, Beaconing)
        │
        ▼
[ internal/report ]    Renders Table, JSON, or OASIS SARIF v2.1.0
```

## Package Boundaries

- `cmd/flowaudit`: CLI entrypoint, flag parsing, exit codes, file output handling.
- `internal/pcap`: Streaming reader for Classic PCAP and PCAPNG + synthetic capture builder for deterministic tests and benchmarks.
- `internal/proto`: Bounds-checked binary decoders (`encoding/binary`) for Ethernet, 802.1Q, IPv4, IPv6, TCP, UDP, and DNS (with RFC 1035 compression loop defense).
- `internal/tlsaudit`: Passive TLS Record & `ClientHello` parser with RFC 8701 GREASE filtering and JA3 fingerprint calculation (`crypto/md5`).
- `internal/flow`: 5-tuple flow state aggregator (`netip.Addr` keys, inter-arrival times, flag tallies, TLS metadata).
- `internal/rules`: Deterministic audit engine with configurable thresholds and MITRE ATT&CK metadata.
- `internal/report`: Formatters for human-readable CLI tables, structured JSON, and SARIF v2.1.0.

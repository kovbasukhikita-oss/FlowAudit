# Real-World PCAP & Throughput Evaluation

## 1. Methodology

To validate parser correctness, zero-panic resilience, false-positive discipline, and single-core throughput, `FlowAudit v1.0.0` was evaluated against four unmodified public packet captures from the official Wireshark repository (`github.com/wireshark/wireshark/tree/master/test/captures`) and one deterministic 100,000-packet synthetic stress capture combining benign enterprise traffic with four distinct attack patterns.

- **Binary Compilation:** Static air-gapped binary built via `CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" ./cmd/flowaudit`.
- **Timing Protocol:** Each capture was executed **7 consecutive times** using `--format json`, recording the **median** internal decode-and-audit pipeline latency (`processing_ms`), packet throughput (`packets_per_sec`), and byte throughput (`mb_per_sec`).
- **Repository Hygiene:** All evaluation PCAPs were staged exclusively inside `data/pcaps/` (git-ignored) and removed after measurement verification.

## 2. Test Environment

| Parameter | Value |
| :--- | :--- |
| Operating System | Windows 11 (`10.0.22631`, `AMD64`) |
| Logical CPU Cores | 8 logical processors |
| Go Toolchain | `go1.27.5 windows/amd64` (`go.mod` compatibility target `go 1.22`) |
| Gate Interpreter | `Python 3.14.7` |
| External Go Dependencies | `0` (standard library only) |

## 3. Measured Results

| File | Format | Bytes | SHA-256 (prefix) | Packets (IP / Non-IP / Bad) | Flows | TLS Flows | Median Time (ms) | Speed (pkt/s) | Speed (MB/s) | Findings |
| :--- | :--- | ---: | :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| `wireshark_dns_mdns.pcap` | PCAP | 72,858 | `4627bc7d6b0ae25c` | 587 (577 / 10 / 0) | 183 | 1 | 0.542 | 1,083,026 | 128.20 | 1 (`FA-TLS-003`) |
| `wireshark_fortigate_tls.pcapng` | PCAPNG | 13,360 | `4c0e841dcc6327ae` | 45 (45 / 0 / 0) | 2 | 0 | 0.502 | 89,641 | 25.38 | 0 |
| `wireshark_tls_renegotiation.pcap` | PCAP | 12,935 | `a3472920f5080ac3` | 53 (53 / 0 / 0) | 2 | 1 | 0.503 | 105,368 | 24.52 | 1 (`FA-TLS-003`) |
| `wireshark_tls13_rfc8446.pcap` | PCAP | 4,158 | `e24aaedb2912f9ea` | 13 (13 / 0 / 0) | 4 | 2 | 0.502 | 25,896 | 7.90 | 2 (`FA-TLS-003`) |
| `synth_benchmark_100k.pcap` | PCAP | 11,519,386 | `2a70557334327f67` | 100,000 (100,000 / 0 / 0) | 573 | 501 | 40.149 | 2,490,722 | 273.62 | 4 (`SCAN`, `TLS`, `DNS`, `C2`) |

### Capture-by-Capture Observations

1. **`wireshark_dns_mdns.pcap` (`dns-mdns.pcap`):**
   - Contains 587 frames of real multicast/unicast DNS traffic mixed with LAN background traffic (including 10 non-IP L2 frames cleanly skipped without errors).
   - Note on port scoping: `internal/proto` triggers `ParseDNS` strictly on standard DNS port `53` (UDP/TCP), not multicast DNS (`UDP/5353`). Thus, mDNS `.local` frames on `UDP/5353` are aggregated as normal UDP flows without `ParseDNS` QNAME dissection, while standard unicast DNS queries on port `53` are parsed and produce **zero false positives** under `FA-DNS-004`.
   - Passively discovered an embedded IoT Blink camera TLS `ClientHello` (`SNI: *.immedia-semi.com`, `JA3: 4865549a5dc65870b1b3f9ac1caa1621`) and raised `FA-TLS-003 (MEDIUM)` because the device advertised legacy `CBC-SHA1` cipher suites.
2. **`wireshark_fortigate_tls.pcapng` (`fortinet_sso_fortigate_tls.pcapng`):**
   - Validated PCAPNG `SHB` + `IDB` + `EPB` block parsing across 45 IPv4/TCP packets and 2 flows (`13634 <-> 8001`, Fortinet FSSO-over-TLS) with 0 malformed packets and 0 false positives.
   - **Why `TLS Flows = 0` (`0 SNI, 0 JA3`):** Packet #4 (`13634 -> 8001`) initiates a **1,460-byte** TLS `ClientHello` record (`0x16 0x03 0x01`, `RecordLen = 0x05AF = 1,455` bytes, `HandshakeLen = 0x0005AB = 1,451` bytes). Because 12 bytes of TCP options (`DataOffset = 32`) reduce the Ethernet TCP payload MSS to **1,448 bytes**, the `ClientHello` record is split across two TCP segments: Packet #4 (`1,448` bytes) and Packet #6 (`12` trailing bytes). By design, `FlowAudit` performs stateless single-segment inspection (`5 + recLen <= len(payload)`) without TCP stream reassembly, so this multi-segment `ClientHello` is skipped cleanly rather than buffered.
3. **`wireshark_tls_renegotiation.pcap` (`tls-renegotiation.pcap`):**
   - Extracted TLS 1.2 `ClientHello` on non-standard port `4433` (`JA3: 4ca5b7a4ac1cb43284f26f312d508b2d`) and flagged `TLS_RSA_WITH_AES_128_CBC_SHA` (`CWE-327`).
4. **`wireshark_tls13_rfc8446.pcap` (`tls13-rfc8446.pcap`):**
   - Extracted two distinct `ClientHello` fingerprints (`25bd5fc6fcc031c1c87f93613e0252ce` and `7ed44a80eb19c620609c3b5cbc2eafd0`, TLS 1.3 draft-28 `0x7f1c`). Flagged `FA-TLS-003 (HIGH)` because the client offered `TLS_RSA_WITH_3DES_EDE_CBC_SHA` (Sweet32 `3DES`) and `CBC-SHA1` suites as backward-compatibility fallbacks.
5. **`synth_benchmark_100k.pcap` (100,000-packet stress benchmark):**
   - Sustained **2.49 million packets/sec** (`273.62 MB/s`) in `40.15 ms` while computing 501 JA3 MD5 digests, inspecting ~10,000 DNS queries, tracking 573 flows via Welford's online variance algorithm, and detecting all 4 injected threats (`FA-SCAN-001`, `FA-TLS-003`, `FA-DNS-004`, `FA-C2-005`) with 0 false positives on the 99,900 baseline packets.

---

## 4. Limitations & Trade-Offs

- **Windows Timer Resolution Floor (~0.5 ms) on Micro-Captures:**
  On Windows 11, Go wall-clock elapsed measurements (`time.Since`) observe an OS timer granularity floor of ~`0.5 ms` for sub-millisecond operations. Consequently, tiny captures (`4.1–13.4 KB`, `13–53` packets) all clamp near `0.502–0.503 ms`, which artificially depresses their calculated `pkt/s` (`25.9k–105.4k pkt/s`) and `MB/s` (`7.9–25.4 MB/s`) figures. The 100,000-packet benchmark (`40.149 ms`, **2.49M pkt/s**, **273.62 MB/s**) spans ~80 timer ticks and accurately reflects steady-state engine throughput.
- **Single-Segment TLS `ClientHello` Inspection (No TCP Stream Reassembly):**
  `FlowAudit` inspects each TCP segment payload independently rather than reassembling out-of-order or multi-MTU TCP byte streams. While most TLS 1.0–1.3 `ClientHello` messages (~200–600 bytes) fit inside a single Ethernet MTU, oversized handshakes exceeding a single TCP MSS — such as the 1,460-byte `ClientHello` split across a 1,448-byte and a 12-byte TCP segment in `fortinet_sso_fortigate_tls.pcapng`, or Post-Quantum ML-KEM `ClientHello` records — are skipped without extraction. This trade-off bounds per-flow memory to $O(1)$ and eliminates TCP reassembly state-exhaustion vulnerabilities when auditing untrusted captures.
- **Client-Offered vs. Server-Selected Cipher Posture:**
  `FA-TLS-003` audits the `ClientHello` cipher list to surface weak client cryptographic posture and downgrade attack surface (`CWE-327`). Modern clients that retain legacy `3DES` or `CBC-SHA1` fallback suites alongside TLS 1.3 AEAD suites will trigger `FA-TLS-003` even if the server ultimately negotiates `TLS_AES_128_GCM_SHA256` in `ServerHello`.
- **Link-Layer Scope:**
  `internal/proto` natively decodes Ethernet II (`DLT_EN10MB = 1`, including up to 4 stacked 802.1Q/802.1ad VLAN tags), Raw IP (`DLT_RAW = 101`), and Linux cooked capture v1 (`DLT_LINUX_SLL = 113`). Specialized link headers such as BSD loopback (`DLT_NULL = 0`), Linux SLL2 (`276`), or IEEE 802.11 Radiotap (`127`) are safely tallied under `malformed_packets` without crashing.
- **Encrypted DNS (DoH / DoT / DoQ):**
  `FA-DNS-004` inspects cleartext UDP/TCP port 53 DNS wire queries. DNS-over-HTTPS or DNS-over-TLS hides QNAMEs inside encrypted application records (though periodic C2 heartbeats over DoH remain detectable via `FA-C2-005` inter-arrival CV analysis).

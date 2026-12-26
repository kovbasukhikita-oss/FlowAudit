# FlowAudit Core Engineering & Security Invariants

1. **Strict White-Hat & Air-Gapped Operation**
   - `FlowAudit` only performs passive offline inspection of local `.pcap` and `.pcapng` capture files.
   - Live packet capture, raw sockets, packet crafting/injection on network interfaces, active scanning, and outbound network requests are strictly prohibited.

2. **Zero External Dependencies & Forbidden Imports**
   - `go.mod` must contain zero external dependencies (empty `require`).
   - All Go packages under `cmd/` and `internal/` must only import safe packages from the Go standard library.
   - Forbidden imports and symbols in Go code: `net/http`, `net/rpc`, `net/smtp`, `os/exec`, `plugin`, `net.Dial`, `net.Listen`.

3. **Transparent Binary Parsing**
   - All protocols (PCAP, PCAPNG, Ethernet/802.1Q, IPv4, IPv6, TCP, UDP, DNS, TLS ClientHello) must be parsed explicitly via `encoding/binary` with strict bounds checks.
   - Parsers must never `panic` on truncated, fuzzed, cyclic (e.g., DNS `0xC0` pointer loops), or malformed frames.

4. **Mandatory Verification Gate**
   - Every checkpoint must pass `python scripts/check_gate.py` with exit code `0` (`gofmt`, `go vet`, import/dependency audit, `go test -race ./...`, `go build ./cmd/flowaudit`, and `--help` smoke run).

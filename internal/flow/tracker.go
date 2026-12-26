// Package flow implements 5-tuple network flow aggregation, online inter-arrival
// statistics (Welford's algorithm), and DNS/TLS flow metadata enrichment.
package flow

import (
	"errors"
	"io"
	"math"
	"net/netip"
	"sort"
	"time"

	"github.com/kovbasukhikita-oss/FlowAudit/internal/pcap"
	"github.com/kovbasukhikita-oss/FlowAudit/internal/proto"
	"github.com/kovbasukhikita-oss/FlowAudit/internal/tlsaudit"
)

const (
	maxStoredIntervals = 1024
	maxStoredDNSPerKey = 2048
)

// Key uniquely identifies a unidirectional 5-tuple network flow.
type Key struct {
	SrcIP   netip.Addr
	DstIP   netip.Addr
	SrcPort uint16
	DstPort uint16
	Proto   uint8
}

// ProtoName returns a concise transport protocol label for display and reporting.
func (k Key) ProtoName() string {
	switch k.Proto {
	case proto.IPProtoTCP:
		return "TCP"
	case proto.IPProtoUDP:
		return "UDP"
	case proto.IPProtoICMP:
		return "ICMP"
	case proto.IPProtoICMPv6:
		return "ICMPv6"
	default:
		return "OTHER"
	}
}

// DNSObservation records a single DNS question observed on a flow.
type DNSObservation struct {
	Timestamp time.Time
	Name      string
	QType     uint16
}

// Flow stores aggregated packet, byte, TCP flag, timing, DNS, and TLS metrics for a 5-tuple.
type Flow struct {
	Key          Key
	FirstSeen    time.Time
	LastSeen     time.Time
	Packets      uint64
	Bytes        uint64
	PayloadBytes uint64

	// TCP flag counters
	SYNCount      uint64
	SYNACKCount   uint64
	ACKCount      uint64
	FINCount      uint64
	RSTCount      uint64
	PSHCount      uint64
	TCPFlagsUnion uint8

	// Inter-arrival timing (Welford online mean & M2 in seconds + bounded sample slice)
	IntervalCount   uint64
	IntervalMeanSec float64
	intervalM2Sec   float64
	Intervals       []time.Duration

	// Passive TLS ClientHello metadata
	TLSDetected   bool
	TLSVersion    uint16
	SNI           string
	JA3String     string
	JA3Hash       string
	DeprecatedTLS bool
	WeakCiphers   []tlsaudit.WeakCipher

	// Passive DNS query metadata
	DNSQueryCount uint64
	DNSQueries    []DNSObservation
}

// IntervalStdDevSec returns the sample standard deviation of packet inter-arrival times in seconds.
func (f *Flow) IntervalStdDevSec() float64 {
	if f.IntervalCount < 2 {
		return 0
	}
	variance := f.intervalM2Sec / float64(f.IntervalCount-1)
	if variance < 0 {
		return 0
	}
	return math.Sqrt(variance)
}

// IntervalCV returns the Coefficient of Variation (stddev / mean) for inter-arrival intervals.
// Returns +Inf when insufficient intervals exist or mean is zero.
func (f *Flow) IntervalCV() float64 {
	if f.IntervalCount < 2 || f.IntervalMeanSec <= 0 {
		return math.Inf(1)
	}
	return f.IntervalStdDevSec() / f.IntervalMeanSec
}

// Summary captures global capture-wide telemetry produced by Tracker.
type Summary struct {
	Format           pcap.Format
	TotalPackets     uint64
	TotalBytes       uint64
	IPPackets        uint64
	NonIPPackets     uint64
	MalformedPackets uint64
	FirstTimestamp   time.Time
	LastTimestamp    time.Time
	Flows            []*Flow
}

// Tracker aggregates packets into deterministic 5-tuple Flow records.
type Tracker struct {
	flows   map[Key]*Flow
	summary Summary
}

// NewTracker creates an empty 5-tuple flow aggregator.
func NewTracker() *Tracker {
	return &Tracker{
		flows: make(map[Key]*Flow, 256),
	}
}

// IngestReader streams every packet from r into a fresh Tracker and returns its Summary.
func IngestReader(r *pcap.Reader) (Summary, error) {
	tr := NewTracker()
	tr.summary.Format = r.Format()
	for {
		pkt, err := r.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return Summary{}, err
		}
		tr.ObservePacket(pkt)
	}
	return tr.Finalize(), nil
}

// ObservePacket decodes a captured packet and updates its corresponding 5-tuple Flow.
func (t *Tracker) ObservePacket(pkt pcap.Packet) {
	t.summary.TotalPackets++
	t.summary.TotalBytes += uint64(pkt.CaptureLen)

	if !pkt.Timestamp.IsZero() {
		if t.summary.FirstTimestamp.IsZero() || pkt.Timestamp.Before(t.summary.FirstTimestamp) {
			t.summary.FirstTimestamp = pkt.Timestamp
		}
		if t.summary.LastTimestamp.IsZero() || pkt.Timestamp.After(t.summary.LastTimestamp) {
			t.summary.LastTimestamp = pkt.Timestamp
		}
	}

	dec, err := proto.DecodePacket(pkt.LinkType, pkt.Data)
	if err != nil {
		t.summary.MalformedPackets++
		return
	}
	if !dec.SrcIP.IsValid() || !dec.DstIP.IsValid() {
		t.summary.NonIPPackets++
		return
	}
	t.summary.IPPackets++

	key := Key{
		SrcIP:   dec.SrcIP,
		DstIP:   dec.DstIP,
		SrcPort: dec.SrcPort,
		DstPort: dec.DstPort,
		Proto:   dec.TransportProto,
	}

	fl, exists := t.flows[key]
	if !exists {
		fl = &Flow{
			Key:       key,
			FirstSeen: pkt.Timestamp,
			LastSeen:  pkt.Timestamp,
		}
		t.flows[key] = fl
	} else {
		if !pkt.Timestamp.IsZero() && !fl.LastSeen.IsZero() {
			delta := pkt.Timestamp.Sub(fl.LastSeen)
			if delta >= 0 {
				fl.recordInterval(delta)
			}
		}
		if !pkt.Timestamp.IsZero() && (fl.FirstSeen.IsZero() || pkt.Timestamp.Before(fl.FirstSeen)) {
			fl.FirstSeen = pkt.Timestamp
		}
		if !pkt.Timestamp.IsZero() && pkt.Timestamp.After(fl.LastSeen) {
			fl.LastSeen = pkt.Timestamp
		}
	}

	fl.Packets++
	fl.Bytes += uint64(pkt.CaptureLen)
	fl.PayloadBytes += uint64(len(dec.Payload))

	if dec.TCP != nil {
		fl.TCPFlagsUnion |= dec.TCP.Flags
		if dec.TCP.HasSYN() && dec.TCP.HasACK() {
			fl.SYNACKCount++
		} else if dec.TCP.HasSYN() {
			fl.SYNCount++
		}
		if dec.TCP.HasACK() {
			fl.ACKCount++
		}
		if dec.TCP.HasFIN() {
			fl.FINCount++
		}
		if dec.TCP.HasRST() {
			fl.RSTCount++
		}
		if dec.TCP.HasPSH() {
			fl.PSHCount++
		}

		// Opportunistically inspect TCP payload for TLS ClientHello on any port.
		if !fl.TLSDetected && len(dec.Payload) >= 43 && dec.Payload[0] == tlsaudit.ContentTypeHandshake {
			if ch, err := tlsaudit.ParseClientHello(dec.Payload); err == nil {
				fl.TLSDetected = true
				fl.TLSVersion = ch.EffectiveVersion()
				fl.SNI = ch.SNI
				fl.JA3String = ch.JA3String
				fl.JA3Hash = ch.JA3Hash
				fl.DeprecatedTLS = ch.IsDeprecatedVersion()
				fl.WeakCiphers = ch.WeakCiphers()
			}
		}
	}

	if dec.DNS != nil && !dec.DNS.IsResponse {
		for _, q := range dec.DNS.Questions {
			if q.Name == "" {
				continue
			}
			fl.DNSQueryCount++
			if len(fl.DNSQueries) < maxStoredDNSPerKey {
				fl.DNSQueries = append(fl.DNSQueries, DNSObservation{
					Timestamp: pkt.Timestamp,
					Name:      q.Name,
					QType:     q.Type,
				})
			}
		}
	}
}

func (f *Flow) recordInterval(d time.Duration) {
	sec := d.Seconds()
	f.IntervalCount++
	delta := sec - f.IntervalMeanSec
	f.IntervalMeanSec += delta / float64(f.IntervalCount)
	delta2 := sec - f.IntervalMeanSec
	f.intervalM2Sec += delta * delta2

	if len(f.Intervals) < maxStoredIntervals {
		f.Intervals = append(f.Intervals, d)
	}
}

// Finalize sorts aggregated flows deterministically and returns the capture Summary.
func (t *Tracker) Finalize() Summary {
	out := t.summary
	flows := make([]*Flow, 0, len(t.flows))
	for _, fl := range t.flows {
		flows = append(flows, fl)
	}
	sort.Slice(flows, func(i, j int) bool {
		a, b := flows[i], flows[j]
		if !a.FirstSeen.Equal(b.FirstSeen) {
			return a.FirstSeen.Before(b.FirstSeen)
		}
		if c := a.Key.SrcIP.Compare(b.Key.SrcIP); c != 0 {
			return c < 0
		}
		if c := a.Key.DstIP.Compare(b.Key.DstIP); c != 0 {
			return c < 0
		}
		if a.Key.SrcPort != b.Key.SrcPort {
			return a.Key.SrcPort < b.Key.SrcPort
		}
		if a.Key.DstPort != b.Key.DstPort {
			return a.Key.DstPort < b.Key.DstPort
		}
		return a.Key.Proto < b.Key.Proto
	})
	out.Flows = flows
	return out
}

// Package tlsaudit implements passive binary parsing of TLS Record and Handshake
// ClientHello messages, RFC 8701 GREASE filtering, and JA3 fingerprinting.
package tlsaudit

import (
	"bytes"
	"crypto/md5"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

const (
	ContentTypeHandshake uint8 = 0x16
	HandshakeClientHello uint8 = 0x01

	VersionSSL30 uint16 = 0x0300
	VersionTLS10 uint16 = 0x0301
	VersionTLS11 uint16 = 0x0302
	VersionTLS12 uint16 = 0x0303
	VersionTLS13 uint16 = 0x0304

	ExtServerName        uint16 = 0x0000
	ExtSupportedGroups   uint16 = 0x000a
	ExtECPointFormats    uint16 = 0x000b
	ExtSupportedVersions uint16 = 0x002b
)

var (
	ErrNotTLSHandshake = errors.New("tlsaudit: payload is not a TLS Handshake record")
	ErrNotClientHello  = errors.New("tlsaudit: handshake message is not ClientHello")
	ErrMalformedTLS    = errors.New("tlsaudit: malformed or truncated TLS ClientHello")
)

// ClientHello holds security-relevant metadata extracted passively from a TLS ClientHello.
type ClientHello struct {
	RecordVersion     uint16
	ClientVersion     uint16
	SupportedVersions []uint16
	CipherSuites      []uint16
	Extensions        []uint16
	EllipticCurves    []uint16
	ECPointFormats    []uint8
	SNI               string
	JA3String         string
	JA3Hash           string
}

// IsGREASE reports whether v matches an RFC 8701 GREASE value (0x?a?a where high byte == low byte).
func IsGREASE(v uint16) bool {
	return (v&0x0f0f) == 0x0a0a && (v>>8) == (v&0xff)
}

// EffectiveVersion returns the highest non-GREASE protocol version from extension 0x002b
// if present, otherwise falling back to ClientHello.ClientVersion.
func (ch ClientHello) EffectiveVersion() uint16 {
	var highest uint16
	for _, v := range ch.SupportedVersions {
		if IsGREASE(v) {
			continue
		}
		if v > highest {
			highest = v
		}
	}
	if highest != 0 {
		return highest
	}
	return ch.ClientVersion
}

// IsDeprecatedVersion reports whether the effective TLS version is SSL 3.0, TLS 1.0, or TLS 1.1.
func (ch ClientHello) IsDeprecatedVersion() bool {
	v := ch.EffectiveVersion()
	return v >= VersionSSL30 && v <= VersionTLS11
}

// ParseClientHello inspects a TCP segment payload for a TLS Handshake Record containing
// a ClientHello message and computes its JA3 string and MD5 fingerprint.
func ParseClientHello(payload []byte) (ClientHello, error) {
	// TLS Record header: [0] ContentType (0x16) | [1:3] LegacyRecordVersion | [3:5] RecordLength
	if len(payload) < 9 {
		return ClientHello{}, ErrNotTLSHandshake
	}
	if payload[0] != ContentTypeHandshake {
		return ClientHello{}, ErrNotTLSHandshake
	}
	recVer := binary.BigEndian.Uint16(payload[1:3])
	if recVer < 0x0200 || recVer > 0x0305 {
		return ClientHello{}, ErrNotTLSHandshake
	}
	recLen := int(binary.BigEndian.Uint16(payload[3:5]))
	if recLen < 4 {
		return ClientHello{}, fmt.Errorf("%w: record length %d < 4", ErrMalformedTLS, recLen)
	}
	if 5+recLen > len(payload) {
		return ClientHello{}, fmt.Errorf("%w: record length %d exceeds TCP segment %d", ErrMalformedTLS, recLen, len(payload)-5)
	}

	hs := payload[5 : 5+recLen]
	if hs[0] != HandshakeClientHello {
		return ClientHello{}, ErrNotClientHello
	}
	hsLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	if 4+hsLen > len(hs) {
		return ClientHello{}, fmt.Errorf("%w: handshake length %d exceeds record %d", ErrMalformedTLS, hsLen, len(hs)-4)
	}

	body := hs[4 : 4+hsLen]
	// Minimum ClientHello body: 2 (Version) + 32 (Random) + 1 (SessionID len) + 2 (Cipher len) + 1 (Comp len) = 38 bytes
	if len(body) < 38 {
		return ClientHello{}, fmt.Errorf("%w: ClientHello body %d < 38", ErrMalformedTLS, len(body))
	}

	var out ClientHello
	out.RecordVersion = recVer
	out.ClientVersion = binary.BigEndian.Uint16(body[0:2])

	pos := 2 + 32 // Skip ClientVersion (2) + Random (32)

	// Session ID
	sessLen := int(body[pos])
	pos++
	if sessLen > 32 || pos+sessLen > len(body) {
		return ClientHello{}, fmt.Errorf("%w: invalid session_id length %d", ErrMalformedTLS, sessLen)
	}
	pos += sessLen

	// Cipher Suites
	if pos+2 > len(body) {
		return ClientHello{}, fmt.Errorf("%w: missing cipher_suites length", ErrMalformedTLS)
	}
	csBytesLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	if csBytesLen < 2 || csBytesLen%2 != 0 || pos+csBytesLen > len(body) {
		return ClientHello{}, fmt.Errorf("%w: invalid cipher_suites length %d", ErrMalformedTLS, csBytesLen)
	}
	out.CipherSuites = make([]uint16, 0, csBytesLen/2)
	for i := 0; i < csBytesLen; i += 2 {
		out.CipherSuites = append(out.CipherSuites, binary.BigEndian.Uint16(body[pos+i:pos+i+2]))
	}
	pos += csBytesLen

	// Compression Methods
	if pos+1 > len(body) {
		return ClientHello{}, fmt.Errorf("%w: missing compression_methods length", ErrMalformedTLS)
	}
	compLen := int(body[pos])
	pos++
	if compLen < 1 || pos+compLen > len(body) {
		return ClientHello{}, fmt.Errorf("%w: invalid compression_methods length %d", ErrMalformedTLS, compLen)
	}
	pos += compLen

	// Optional Extensions block
	if pos < len(body) {
		if pos+2 > len(body) {
			return ClientHello{}, fmt.Errorf("%w: truncated extensions length", ErrMalformedTLS)
		}
		extTotalLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
		pos += 2
		if pos+extTotalLen > len(body) {
			return ClientHello{}, fmt.Errorf("%w: extensions length %d exceeds body %d", ErrMalformedTLS, extTotalLen, len(body)-pos)
		}
		exts := body[pos : pos+extTotalLen]
		if err := parseExtensions(exts, &out); err != nil {
			return ClientHello{}, err
		}
	}

	out.JA3String, out.JA3Hash = ComputeJA3(
		out.ClientVersion,
		out.CipherSuites,
		out.Extensions,
		out.EllipticCurves,
		out.ECPointFormats,
	)
	return out, nil
}

func parseExtensions(exts []byte, out *ClientHello) error {
	off := 0
	for off < len(exts) {
		if off+4 > len(exts) {
			return fmt.Errorf("%w: truncated extension header", ErrMalformedTLS)
		}
		extType := binary.BigEndian.Uint16(exts[off : off+2])
		extLen := int(binary.BigEndian.Uint16(exts[off+2 : off+4]))
		off += 4
		if off+extLen > len(exts) {
			return fmt.Errorf("%w: truncated extension 0x%04x body", ErrMalformedTLS, extType)
		}
		extData := exts[off : off+extLen]
		off += extLen

		out.Extensions = append(out.Extensions, extType)
		if IsGREASE(extType) {
			continue
		}

		switch extType {
		case ExtServerName:
			sni, err := parseSNIExtension(extData)
			if err != nil {
				return err
			}
			out.SNI = sni
		case ExtSupportedGroups:
			groups, err := parseUint16ListWith2ByteLen(extData)
			if err != nil {
				return err
			}
			out.EllipticCurves = groups
		case ExtECPointFormats:
			if len(extData) < 1 || 1+int(extData[0]) > len(extData) {
				return fmt.Errorf("%w: malformed ec_point_formats extension", ErrMalformedTLS)
			}
			fmtLen := int(extData[0])
			out.ECPointFormats = make([]uint8, fmtLen)
			copy(out.ECPointFormats, extData[1:1+fmtLen])
		case ExtSupportedVersions:
			if len(extData) < 1 {
				return fmt.Errorf("%w: empty supported_versions extension", ErrMalformedTLS)
			}
			vLen := int(extData[0])
			if vLen < 2 || vLen%2 != 0 || 1+vLen > len(extData) {
				return fmt.Errorf("%w: invalid supported_versions length %d", ErrMalformedTLS, vLen)
			}
			for i := 0; i < vLen; i += 2 {
				out.SupportedVersions = append(out.SupportedVersions, binary.BigEndian.Uint16(extData[1+i:1+i+2]))
			}
		}
	}
	return nil
}

func parseSNIExtension(data []byte) (string, error) {
	if len(data) < 2 {
		return "", fmt.Errorf("%w: short server_name extension", ErrMalformedTLS)
	}
	listLen := int(binary.BigEndian.Uint16(data[0:2]))
	if 2+listLen > len(data) {
		return "", fmt.Errorf("%w: server_name list length exceeds extension", ErrMalformedTLS)
	}
	list := data[2 : 2+listLen]
	pos := 0
	for pos < len(list) {
		if pos+3 > len(list) {
			return "", fmt.Errorf("%w: truncated server_name entry", ErrMalformedTLS)
		}
		nameType := list[pos]
		nameLen := int(binary.BigEndian.Uint16(list[pos+1 : pos+3]))
		pos += 3
		if pos+nameLen > len(list) {
			return "", fmt.Errorf("%w: server_name host length exceeds list", ErrMalformedTLS)
		}
		if nameType == 0x00 && nameLen > 0 {
			return strings.ToLower(string(list[pos : pos+nameLen])), nil
		}
		pos += nameLen
	}
	return "", nil
}

func parseUint16ListWith2ByteLen(data []byte) ([]uint16, error) {
	if len(data) < 2 {
		return nil, fmt.Errorf("%w: short uint16 list extension", ErrMalformedTLS)
	}
	byteLen := int(binary.BigEndian.Uint16(data[0:2]))
	if byteLen%2 != 0 || 2+byteLen > len(data) {
		return nil, fmt.Errorf("%w: malformed uint16 list length %d", ErrMalformedTLS, byteLen)
	}
	res := make([]uint16, 0, byteLen/2)
	for i := 0; i < byteLen; i += 2 {
		res = append(res, binary.BigEndian.Uint16(data[2+i:4+i]))
	}
	return res, nil
}

// ComputeJA3 constructs the canonical 5-field JA3 decimal string (excluding RFC 8701 GREASE
// values) and returns both the raw JA3 string and its lowercase hex MD5 digest.
func ComputeJA3(version uint16, ciphers, exts, curves []uint16, pointFormats []uint8) (string, string) {
	var b strings.Builder
	b.WriteString(strconv.FormatUint(uint64(version), 10))
	b.WriteByte(',')
	writeUint16NonGREASE(&b, ciphers)
	b.WriteByte(',')
	writeUint16NonGREASE(&b, exts)
	b.WriteByte(',')
	writeUint16NonGREASE(&b, curves)
	b.WriteByte(',')
	for i, pf := range pointFormats {
		if i > 0 {
			b.WriteByte('-')
		}
		b.WriteString(strconv.FormatUint(uint64(pf), 10))
	}

	ja3Str := b.String()
	sum := md5.Sum([]byte(ja3Str))
	return ja3Str, hex.EncodeToString(sum[:])
}

func writeUint16NonGREASE(b *strings.Builder, vals []uint16) {
	written := 0
	for _, v := range vals {
		if IsGREASE(v) {
			continue
		}
		if written > 0 {
			b.WriteByte('-')
		}
		b.WriteString(strconv.FormatUint(uint64(v), 10))
		written++
	}
}

// ClientHelloSpec defines parameters for generating synthetic TLS ClientHello records in tests.
type ClientHelloSpec struct {
	RecordVersion     uint16
	ClientVersion     uint16
	CipherSuites      []uint16
	SNI               string
	SupportedVersions []uint16
	SupportedGroups   []uint16
	ECPointFormats    []uint8
	ExtraExtensions   []uint16
}

// BuildClientHelloRecord serializes a valid TLS Record + ClientHello handshake frame.
func BuildClientHelloRecord(spec ClientHelloSpec) []byte {
	recVer := spec.RecordVersion
	if recVer == 0 {
		recVer = VersionTLS10
	}
	cliVer := spec.ClientVersion
	if cliVer == 0 {
		cliVer = VersionTLS12
	}

	var extBuf bytes.Buffer
	writeExt := func(extType uint16, data []byte) {
		var hdr [4]byte
		binary.BigEndian.PutUint16(hdr[0:2], extType)
		binary.BigEndian.PutUint16(hdr[2:4], uint16(len(data)))
		extBuf.Write(hdr[:])
		extBuf.Write(data)
	}

	if spec.SNI != "" {
		host := []byte(spec.SNI)
		sniData := make([]byte, 2+3+len(host))
		binary.BigEndian.PutUint16(sniData[0:2], uint16(3+len(host)))
		sniData[2] = 0x00 // host_name
		binary.BigEndian.PutUint16(sniData[3:5], uint16(len(host)))
		copy(sniData[5:], host)
		writeExt(ExtServerName, sniData)
	}

	if len(spec.SupportedGroups) > 0 {
		gData := make([]byte, 2+2*len(spec.SupportedGroups))
		binary.BigEndian.PutUint16(gData[0:2], uint16(2*len(spec.SupportedGroups)))
		for i, g := range spec.SupportedGroups {
			binary.BigEndian.PutUint16(gData[2+2*i:4+2*i], g)
		}
		writeExt(ExtSupportedGroups, gData)
	}

	if len(spec.ECPointFormats) > 0 {
		pData := make([]byte, 1+len(spec.ECPointFormats))
		pData[0] = uint8(len(spec.ECPointFormats))
		copy(pData[1:], spec.ECPointFormats)
		writeExt(ExtECPointFormats, pData)
	}

	if len(spec.SupportedVersions) > 0 {
		vData := make([]byte, 1+2*len(spec.SupportedVersions))
		vData[0] = uint8(2 * len(spec.SupportedVersions))
		for i, v := range spec.SupportedVersions {
			binary.BigEndian.PutUint16(vData[1+2*i:3+2*i], v)
		}
		writeExt(ExtSupportedVersions, vData)
	}

	for _, extID := range spec.ExtraExtensions {
		writeExt(extID, nil)
	}

	var body bytes.Buffer
	var verBytes [2]byte
	binary.BigEndian.PutUint16(verBytes[:], cliVer)
	body.Write(verBytes[:])

	var random [32]byte
	for i := range random {
		random[i] = byte(i + 1)
	}
	body.Write(random[:])
	body.WriteByte(0x00) // Session ID len = 0

	var csLen [2]byte
	binary.BigEndian.PutUint16(csLen[:], uint16(2*len(spec.CipherSuites)))
	body.Write(csLen[:])
	for _, cs := range spec.CipherSuites {
		var csb [2]byte
		binary.BigEndian.PutUint16(csb[:], cs)
		body.Write(csb[:])
	}

	body.WriteByte(0x01) // Compression methods len = 1
	body.WriteByte(0x00) // null compression

	if extBuf.Len() > 0 {
		var eLen [2]byte
		binary.BigEndian.PutUint16(eLen[:], uint16(extBuf.Len()))
		body.Write(eLen[:])
		body.Write(extBuf.Bytes())
	}

	hsLen := body.Len()
	recLen := 4 + hsLen
	out := make([]byte, 5+recLen)
	out[0] = ContentTypeHandshake
	binary.BigEndian.PutUint16(out[1:3], recVer)
	binary.BigEndian.PutUint16(out[3:5], uint16(recLen))
	out[5] = HandshakeClientHello
	out[6] = byte(hsLen >> 16)
	out[7] = byte(hsLen >> 8)
	out[8] = byte(hsLen)
	copy(out[9:], body.Bytes())
	return out
}

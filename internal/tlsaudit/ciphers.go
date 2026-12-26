package tlsaudit

import "fmt"

// WeakCipher describes an insecure or deprecated TLS cipher suite detected in a ClientHello.
type WeakCipher struct {
	ID       uint16
	Name     string
	Category string // NULL, EXPORT, RC4, 3DES, ANON, CBC-SHA1
	Critical bool   // True for broken primitives (NULL, EXPORT, ANON, RC4, DES/3DES)
}

var weakCipherCatalog = map[uint16]WeakCipher{
	// NULL encryption
	0x0001: {0x0001, "TLS_RSA_WITH_NULL_MD5", "NULL", true},
	0x0002: {0x0002, "TLS_RSA_WITH_NULL_SHA", "NULL", true},
	0x003B: {0x003B, "TLS_RSA_WITH_NULL_SHA256", "NULL", true},
	0xC001: {0xC001, "TLS_ECDH_ECDSA_WITH_NULL_SHA", "NULL", true},
	0xC006: {0xC006, "TLS_ECDHE_ECDSA_WITH_NULL_SHA", "NULL", true},
	0xC00B: {0xC00B, "TLS_ECDH_RSA_WITH_NULL_SHA", "NULL", true},
	0xC010: {0xC010, "TLS_ECDHE_RSA_WITH_NULL_SHA", "NULL", true},

	// EXPORT-grade encryption (FREAK / Logjam)
	0x0003: {0x0003, "TLS_RSA_EXPORT_WITH_RC4_40_MD5", "EXPORT", true},
	0x0006: {0x0006, "TLS_RSA_EXPORT_WITH_RC2_CBC_40_MD5", "EXPORT", true},
	0x0008: {0x0008, "TLS_RSA_EXPORT_WITH_DES40_CBC_SHA", "EXPORT", true},
	0x000B: {0x000B, "TLS_DH_DSS_EXPORT_WITH_DES40_CBC_SHA", "EXPORT", true},
	0x000E: {0x000E, "TLS_DH_RSA_EXPORT_WITH_DES40_CBC_SHA", "EXPORT", true},
	0x0011: {0x0011, "TLS_DHE_DSS_EXPORT_WITH_DES40_CBC_SHA", "EXPORT", true},
	0x0014: {0x0014, "TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA", "EXPORT", true},
	0x0017: {0x0017, "TLS_DH_anon_EXPORT_WITH_RC4_40_MD5", "EXPORT", true},
	0x0019: {0x0019, "TLS_DH_anon_EXPORT_WITH_DES40_CBC_SHA", "EXPORT", true},

	// RC4 stream cipher (RFC 7465 prohibited)
	0x0004: {0x0004, "TLS_RSA_WITH_RC4_128_MD5", "RC4", true},
	0x0005: {0x0005, "TLS_RSA_WITH_RC4_128_SHA", "RC4", true},
	0x0018: {0x0018, "TLS_DH_anon_WITH_RC4_128_MD5", "RC4", true},
	0xC002: {0xC002, "TLS_ECDH_ECDSA_WITH_RC4_128_SHA", "RC4", true},
	0xC007: {0xC007, "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA", "RC4", true},
	0xC00C: {0xC00C, "TLS_ECDH_RSA_WITH_RC4_128_SHA", "RC4", true},
	0xC011: {0xC011, "TLS_ECDHE_RSA_WITH_RC4_128_SHA", "RC4", true},

	// DES / 3DES (Sweet32 CVE-2016-2183)
	0x0009: {0x0009, "TLS_RSA_WITH_DES_CBC_SHA", "DES", true},
	0x000A: {0x000A, "TLS_RSA_WITH_3DES_EDE_CBC_SHA", "3DES", true},
	0x0012: {0x0012, "TLS_DHE_DSS_WITH_DES_CBC_SHA", "DES", true},
	0x0013: {0x0013, "TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA", "3DES", true},
	0x0015: {0x0015, "TLS_DHE_RSA_WITH_DES_CBC_SHA", "DES", true},
	0x0016: {0x0016, "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA", "3DES", true},
	0x001A: {0x001A, "TLS_DH_anon_WITH_DES_CBC_SHA", "ANON", true},
	0x001B: {0x001B, "TLS_DH_anon_WITH_3DES_EDE_CBC_SHA", "3DES", true},
	0xC003: {0xC003, "TLS_ECDH_ECDSA_WITH_3DES_EDE_CBC_SHA", "3DES", true},
	0xC008: {0xC008, "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA", "3DES", true},
	0xC00D: {0xC00D, "TLS_ECDH_RSA_WITH_3DES_EDE_CBC_SHA", "3DES", true},
	0xC012: {0xC012, "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA", "3DES", true},

	// Anonymous DH/ECDH (MITM vulnerable)
	0x0034: {0x0034, "TLS_DH_anon_WITH_AES_128_CBC_SHA", "ANON", true},
	0x003A: {0x003A, "TLS_DH_anon_WITH_AES_256_CBC_SHA", "ANON", true},
	0xC015: {0xC015, "TLS_ECDH_anon_WITH_NULL_SHA", "ANON", true},
	0xC016: {0xC016, "TLS_ECDH_anon_WITH_RC4_128_SHA", "ANON", true},
	0xC017: {0xC017, "TLS_ECDH_anon_WITH_3DES_EDE_CBC_SHA", "ANON", true},
	0xC018: {0xC018, "TLS_ECDH_anon_WITH_AES_128_CBC_SHA", "ANON", true},
	0xC019: {0xC019, "TLS_ECDH_anon_WITH_AES_256_CBC_SHA", "ANON", true},

	// Legacy CBC-SHA1 suites (BEAST / Lucky13 / CWE-327 deprecation)
	0x002F: {0x002F, "TLS_RSA_WITH_AES_128_CBC_SHA", "CBC-SHA1", false},
	0x0032: {0x0032, "TLS_DHE_DSS_WITH_AES_128_CBC_SHA", "CBC-SHA1", false},
	0x0033: {0x0033, "TLS_DHE_RSA_WITH_AES_128_CBC_SHA", "CBC-SHA1", false},
	0x0035: {0x0035, "TLS_RSA_WITH_AES_256_CBC_SHA", "CBC-SHA1", false},
	0x0038: {0x0038, "TLS_DHE_DSS_WITH_AES_256_CBC_SHA", "CBC-SHA1", false},
	0x0039: {0x0039, "TLS_DHE_RSA_WITH_AES_256_CBC_SHA", "CBC-SHA1", false},
	0xC004: {0xC004, "TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA", "CBC-SHA1", false},
	0xC005: {0xC005, "TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA", "CBC-SHA1", false},
	0xC009: {0xC009, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", "CBC-SHA1", false},
	0xC00A: {0xC00A, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA", "CBC-SHA1", false},
	0xC00E: {0xC00E, "TLS_ECDH_RSA_WITH_AES_128_CBC_SHA", "CBC-SHA1", false},
	0xC00F: {0xC00F, "TLS_ECDH_RSA_WITH_AES_256_CBC_SHA", "CBC-SHA1", false},
	0xC013: {0xC013, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", "CBC-SHA1", false},
	0xC014: {0xC014, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", "CBC-SHA1", false},
}

// WeakCiphers returns all weak or deprecated cipher suites advertised in ClientHello.
func (ch ClientHello) WeakCiphers() []WeakCipher {
	var found []WeakCipher
	seen := make(map[uint16]struct{})
	for _, id := range ch.CipherSuites {
		if IsGREASE(id) {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		if wc, ok := weakCipherCatalog[id]; ok {
			found = append(found, wc)
		}
	}
	return found
}

// VersionName returns a human-readable protocol name for a TLS version code.
func VersionName(v uint16) string {
	switch v {
	case VersionSSL30:
		return "SSL 3.0"
	case VersionTLS10:
		return "TLS 1.0"
	case VersionTLS11:
		return "TLS 1.1"
	case VersionTLS12:
		return "TLS 1.2"
	case VersionTLS13:
		return "TLS 1.3"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

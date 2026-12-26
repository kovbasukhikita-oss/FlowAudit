package tlsaudit

import (
	"crypto/md5"
	"encoding/hex"
	"errors"
	"testing"
)

func TestParseTLS13WithGREASEAndJA3(t *testing.T) {
	rec := BuildClientHelloRecord(ClientHelloSpec{
		RecordVersion: VersionTLS10,
		ClientVersion: VersionTLS12,
		CipherSuites: []uint16{
			0x0a0a, // GREASE (must be ignored by JA3 and WeakCiphers)
			0x1301, // TLS_AES_128_GCM_SHA256
			0x1302, // TLS_AES_256_GCM_SHA384
			0xc02f, // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
		},
		SNI:               "Api.Example.COM",
		SupportedGroups:   []uint16{0x2a2a, 0x001d, 0x0017}, // GREASE, x25519(29), secp256r1(23)
		ECPointFormats:    []uint8{0},
		SupportedVersions: []uint16{0x3a3a, VersionTLS13, VersionTLS12},
		ExtraExtensions:   []uint16{0x4a4a}, // GREASE extension
	})

	ch, err := ParseClientHello(rec)
	if err != nil {
		t.Fatalf("ParseClientHello failed: %v", err)
	}

	if ch.SNI != "api.example.com" {
		t.Errorf("got SNI %q, want api.example.com", ch.SNI)
	}
	if ch.EffectiveVersion() != VersionTLS13 {
		t.Errorf("got effective version %s, want TLS 1.3", VersionName(ch.EffectiveVersion()))
	}
	if ch.IsDeprecatedVersion() {
		t.Errorf("TLS 1.3 must not be marked deprecated")
	}
	if weak := ch.WeakCiphers(); len(weak) != 0 {
		t.Errorf("expected 0 weak ciphers, got %+v", weak)
	}

	wantJA3 := "771,4865-4866-49199,0-10-11-43,29-23,0"
	if ch.JA3String != wantJA3 {
		t.Fatalf("got JA3 %q, want %q", ch.JA3String, wantJA3)
	}
	wantSum := md5.Sum([]byte(wantJA3))
	wantHash := hex.EncodeToString(wantSum[:])
	if ch.JA3Hash != wantHash {
		t.Fatalf("got JA3Hash %s, want %s", ch.JA3Hash, wantHash)
	}
}

func TestDeprecatedTLSAndWeakCiphersDetection(t *testing.T) {
	rec := BuildClientHelloRecord(ClientHelloSpec{
		RecordVersion: VersionTLS10,
		ClientVersion: VersionTLS10,
		CipherSuites: []uint16{
			0x0005, // TLS_RSA_WITH_RC4_128_SHA
			0x000A, // TLS_RSA_WITH_3DES_EDE_CBC_SHA
			0x002F, // TLS_RSA_WITH_AES_128_CBC_SHA
		},
		SNI: "legacy.corp.example",
	})

	ch, err := ParseClientHello(rec)
	if err != nil {
		t.Fatalf("ParseClientHello failed: %v", err)
	}
	if !ch.IsDeprecatedVersion() || VersionName(ch.EffectiveVersion()) != "TLS 1.0" {
		t.Fatalf("expected TLS 1.0 deprecated, got %s", VersionName(ch.EffectiveVersion()))
	}
	weak := ch.WeakCiphers()
	if len(weak) != 3 {
		t.Fatalf("got %d weak ciphers, want 3: %+v", len(weak), weak)
	}
}

func TestMalformedTLSRecordsNoPanic(t *testing.T) {
	if _, err := ParseClientHello([]byte("GET / HTTP/1.1\r\n")); !errors.Is(err, ErrNotTLSHandshake) {
		t.Errorf("HTTP payload: got %v, want ErrNotTLSHandshake", err)
	}

	valid := BuildClientHelloRecord(ClientHelloSpec{
		CipherSuites: []uint16{0x1301},
		SNI:          "test.local",
	})
	for cut := 1; cut < len(valid); cut++ {
		_, err := ParseClientHello(valid[:cut])
		if err == nil {
			t.Fatalf("expected error on truncated ClientHello cut=%d", cut)
		}
	}
}

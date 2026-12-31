package certificate

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"strings"
	"testing"

	"github.com/pbergman/acme-stateless/pemutil"
)

func TestMarshalAndUnmarshalPEM_MultiBlockChain(t *testing.T) {
	chainPEM, key := mustChainPEM(t, []string{"example.com", "https://example.com"}, "example.com")
	rec, err := NewRecord(
		"https://letsencrypt.org",
		"https://letsencrypt.org",
		chainPEM,
		key,
		map[string]string{"env": "prod"},
	)
	if err != nil {
		t.Fatalf("NewRecord: %v", err)
	}

	var buf bytes.Buffer
	if err := MarshalRecord(&buf, rec); err != nil {
		t.Fatalf("MarshalRecord: %v", err)
	}

	raw := buf.String()
	if !strings.Contains(raw, "-----BEGIN ACME CERTIFICATE META-----") {
		t.Error("expected ACME CERTIFICATE META PEM block")
	}
	if !strings.Contains(raw, "-----BEGIN PRIVATE KEY-----") {
		t.Error("expected PKCS#8 PRIVATE KEY PEM block")
	}
	if strings.Count(raw, "-----BEGIN CERTIFICATE-----") != 2 {
		t.Errorf("expected 2 CERTIFICATE PEM blocks, got %d", strings.Count(raw, "-----BEGIN CERTIFICATE-----"))
	}

	decoded, err := UnmarshalPEM(&buf)
	if err != nil {
		t.Fatalf("UnmarshalPEM: %v", err)
	}

	if len(decoded.Chain()) != 2 {
		t.Fatalf("expected 2 certificates in decoded chain, got %d", len(decoded.Chain()))
	}
	if decoded.AccountKID() != rec.AccountKID() {
		t.Errorf("expected KID %q, got %q", rec.AccountKID(), decoded.AccountKID())
	}
}

func TestUnmarshalPEM_AlternativeKeyFormats(t *testing.T) {
	chainPEM, _ := mustChainPEM(t, []string{"example.com"}, "example.com")

	// Build metadata block once
	var metaBuf bytes.Buffer
	meta := &RecordData{
		PrimaryDomain: "example.com",
		Domains:       []string{"example.com"},
		AccountKID:    "https://letsencrypt.org",
		Directory:     "https://letsencrypt.org",
	}
	if err := pemutil.EncodeGobBlock(&metaBuf, pemMetaBlockType, meta); err != nil {
		t.Fatalf("EncodeGobBlock: %v", err)
	}

	t.Run("SEC1 EC PRIVATE KEY", func(t *testing.T) {
		ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("generate EC key: %v", err)
		}
		ecDER, err := x509.MarshalECPrivateKey(ecKey)
		if err != nil {
			t.Fatalf("marshal EC key: %v", err)
		}

		var stream bytes.Buffer
		stream.Write(metaBuf.Bytes())
		_ = pem.Encode(&stream, &pem.Block{Type: "EC PRIVATE KEY", Bytes: ecDER})
		stream.Write(chainPEM)

		rec, err := UnmarshalPEM(&stream)
		if err != nil {
			t.Fatalf("UnmarshalPEM with EC PRIVATE KEY failed: %v", err)
		}
		if rec.PrivateKey() == nil {
			t.Fatal("expected non-nil PrivateKey")
		}
	})

	t.Run("PKCS1 RSA PRIVATE KEY", func(t *testing.T) {
		rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatalf("generate RSA key: %v", err)
		}
		rsaDER := x509.MarshalPKCS1PrivateKey(rsaKey)

		var stream bytes.Buffer
		stream.Write(metaBuf.Bytes())
		_ = pem.Encode(&stream, &pem.Block{Type: "RSA PRIVATE KEY", Bytes: rsaDER})
		stream.Write(chainPEM)

		rec, err := UnmarshalPEM(&stream)
		if err != nil {
			t.Fatalf("UnmarshalPEM with RSA PRIVATE KEY failed: %v", err)
		}
		if rec.PrivateKey() == nil {
			t.Fatal("expected non-nil PrivateKey")
		}
	})
}

func TestUnmarshalPEM_MissingBlocks(t *testing.T) {
	chainPEM, key := mustChainPEM(t, []string{"example.com"}, "example.com")

	var keyOnly bytes.Buffer
	_ = pemutil.EncodePrivateKey(&keyOnly, key)

	if _, err := UnmarshalPEM(&keyOnly); err == nil {
		t.Error("expected error when metadata and certificate blocks are missing")
	}

	if _, err := UnmarshalPEM(bytes.NewReader(chainPEM)); err == nil {
		t.Error("expected error when metadata and private key blocks are missing")
	}
}

func TestMarshalChain_EmptyError(t *testing.T) {
	var buf bytes.Buffer
	if err := MarshalChain(&buf, nil); err == nil {
		t.Error("expected error when marshaling empty chain")
	}
}

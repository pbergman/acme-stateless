package account

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"io"
	"maps"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/mholt/acmez/v3/acme"
)

func TestMarshalRecord_Validation(t *testing.T) {
	var buf bytes.Buffer

	if err := MarshalRecord(&buf, nil); err == nil {
		t.Fatal("expected error when record is nil")
	}

	if err := MarshalRecord(&buf, &Record{}); err == nil {
		t.Fatal("expected error when private key is nil")
	}

	key, err := GenerateKeyWithAlgorithm("")
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	rec := &Record{
		data: &RecordData{Directory: "https://ca.example"},
		key:  key,
	}
	if err := MarshalRecord(&buf, rec); err == nil {
		t.Fatal("expected error when KID is empty")
	}
}

func TestMarshalAndUnmarshalPEM_RoundTrip(t *testing.T) {
	key, err := GenerateKeyWithAlgorithm("rsa-2048")
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}

	orig, err := NewRecord("https://ca.example", acme.Account{
		Location:   "https://ca.example",
		Status:     acme.StatusValid,
		PrivateKey: key,
	}, map[string]string{"team": "core", "env": "prod"})
	if err != nil {
		t.Fatalf("NewRecord: %v", err)
	}

	var buf bytes.Buffer
	if err := MarshalRecord(&buf, orig); err != nil {
		t.Fatalf("MarshalRecord: %v", err)
	}

	// Use iotest.OneByteReader to exercise split-boundary handling in scanner
	restored, err := UnmarshalPEM(iotest.OneByteReader(bytes.NewReader(buf.Bytes())))
	if err != nil {
		t.Fatalf("UnmarshalPEM: %v", err)
	}

	if restored.KID() != orig.KID() || restored.Directory() != orig.Directory() || restored.Status() != orig.Status() {
		t.Fatalf("restored metadata mismatch: got %+v, want %+v", snapshotRecord(restored).data, orig.data)
	}
	if !maps.Equal(restored.Tags(), orig.Tags()) {
		t.Fatalf("restored tags mismatch: got %v, want %v", restored.Tags(), orig.Tags())
	}

	origThumb, err := orig.Thumbprint()
	if err != nil {
		t.Fatalf("orig Thumbprint: %v", err)
	}
	restoredThumb, err := restored.Thumbprint()
	if err != nil {
		t.Fatalf("restored Thumbprint: %v", err)
	}
	if origThumb != restoredThumb {
		t.Fatalf("thumbprint mismatch: got %s, want %s", restoredThumb, origThumb)
	}
}

func TestUnmarshalPEM_Errors(t *testing.T) {
	key, err := GenerateKeyWithAlgorithm("")
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	rec, err := NewRecord("https://ca.example", acme.Account{
		Location:   "https://ca.example",
		Status:     acme.StatusValid,
		PrivateKey: key,
	}, nil)
	if err != nil {
		t.Fatalf("NewRecord: %v", err)
	}

	var validPEM bytes.Buffer
	if err := MarshalRecord(&validPEM, rec); err != nil {
		t.Fatalf("MarshalRecord: %v", err)
	}

	// Extract individual PEM blocks to test missing-block errors
	var metaBlock, keyBlock []byte
	rest := validPEM.Bytes()
	for len(rest) > 0 {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		encoded := pem.EncodeToMemory(b)
		if b.Type == pemMetaBlockType {
			metaBlock = encoded
		} else {
			keyBlock = encoded
		}
	}

	tests := []struct {
		name  string
		input string
	}{
		{
			name:  "empty stream",
			input: "",
		},
		{
			name:  "missing metadata block",
			input: string(keyBlock),
		},
		{
			name:  "missing private key block",
			input: string(metaBlock),
		},
		{
			name:  "corrupt gob metadata",
			input: string(pem.EncodeToMemory(&pem.Block{Type: pemMetaBlockType, Bytes: []byte("not-gob")})) + string(keyBlock),
		},
		{
			name:  "unclosed PEM block",
			input: "-----BEGIN ACME ACCOUNT META-----\nYWJj\n",
		},
		{
			name:  "malformed END line",
			input: "-----BEGIN ACME ACCOUNT META-----\nYWJj\n-----END ACME ACCOUNT META",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := UnmarshalPEM(strings.NewReader(tc.input)); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestParseRawKey(t *testing.T) {
	// 1. PKCS#8 (Ed25519)
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(edPriv)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8PEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
	if _, err := ParseRawKey(bytes.NewReader(pkcs8PEM)); err != nil {
		t.Fatalf("ParseRawKey PKCS#8 failed: %v", err)
	}

	// 2. SEC1 EC
	ecKey, err := GenerateKeyWithAlgorithm("ecdsa-p256")
	if err != nil {
		t.Fatal(err)
	}
	sec1, err := x509.MarshalECPrivateKey(ecKey.(*ecdsa.PrivateKey))
	if err != nil {
		t.Fatal(err)
	}
	ecPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: sec1})
	if _, err := ParseRawKey(bytes.NewReader(ecPEM)); err != nil {
		t.Fatalf("ParseRawKey SEC1 EC failed: %v", err)
	}

	// 3. PKCS#1 RSA
	rsaKey, err := GenerateKeyWithAlgorithm("rsa-2048")
	if err != nil {
		t.Fatal(err)
	}
	pkcs1 := x509.MarshalPKCS1PrivateKey(rsaKey.(*rsa.PrivateKey))
	rsaPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: pkcs1})
	if _, err := ParseRawKey(bytes.NewReader(rsaPEM)); err != nil {
		t.Fatalf("ParseRawKey PKCS#1 RSA failed: %v", err)
	}

	// 4. Multi-block bundle (preamble + unrelated block + key)
	bundle := io.MultiReader(
		strings.NewReader("# leading comment before PEM\n"),
		bytes.NewReader(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("dummy")})),
		bytes.NewReader(ecPEM),
	)
	if _, err := ParseRawKey(bundle); err != nil {
		t.Fatalf("ParseRawKey bundle failed: %v", err)
	}

	// 5. Missing key block
	if _, err := ParseRawKey(strings.NewReader("no pem here")); err == nil {
		t.Fatal("expected error when no private key block is present")
	}

	// 6. Invalid DER inside PRIVATE KEY block
	badDER := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("invalid-der")})
	if _, err := ParseRawKey(bytes.NewReader(badDER)); err == nil {
		t.Fatal("expected error for invalid private key DER")
	}
}

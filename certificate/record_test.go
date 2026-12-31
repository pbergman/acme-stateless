package certificate

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"slices"
	"testing"
	"time"
)

func mustChainPEM(t *testing.T, dnsNames []string, commonName string) ([]byte, *ecdsa.PrivateKey) {
	t.Helper()

	// Create intermediate CA
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Intermediate CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}

	// Create leaf signed by intermediate CA
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate leaf key: %v", err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(0x1234ABCD),
		Subject:      pkix.Name{CommonName: commonName},
		DNSNames:     dnsNames,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(90 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caTmpl, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create leaf cert: %v", err)
	}

	var chainPEM []byte
	chainPEM = append(chainPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})...)
	chainPEM = append(chainPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})...)
	return chainPEM, leafKey
}

func TestNewRecord_Validation(t *testing.T) {
	chainPEM, key := mustChainPEM(t, []string{"example.com"}, "example.com")
	dir := "https://letsencrypt.org"
	kid := "https://letsencrypt.org"

	if _, err := NewRecord("", kid, chainPEM, key, nil); err == nil {
		t.Error("expected error for empty directory")
	}
	if _, err := NewRecord(dir, "", chainPEM, key, nil); err == nil {
		t.Error("expected error for empty accountKID")
	}
	if _, err := NewRecord(dir, kid, chainPEM, nil, nil); err == nil {
		t.Error("expected error for nil key")
	}
	if _, err := NewRecord(dir, kid, []byte("invalid pem"), key, nil); err == nil {
		t.Error("expected error for invalid chain PEM")
	}

	// Certificate with no DNSNames and no CommonName should fail
	noNameChain, noNameKey := mustChainPEM(t, nil, "")
	if _, err := NewRecord(dir, kid, noNameChain, noNameKey, nil); err == nil {
		t.Error("expected error when certificate has neither DNSNames nor CommonName")
	}
}

func TestNewRecord_CommonNameFallbackAndFields(t *testing.T) {
	chainPEM, key := mustChainPEM(t, nil, "https://example.com")
	dir := "https://letsencrypt.org"
	kid := "https://letsencrypt.org"

	tags := map[string]string{"env": "prod"}
	rec, err := NewRecord(dir, kid, chainPEM, key, tags)
	if err != nil {
		t.Fatalf("NewRecord: %v", err)
	}

	// Mutating original map must not affect record
	tags["env"] = "hacked"

	if rec.PrimaryDomain() != "https://example.com" {
		t.Errorf("expected PrimaryDomain https://example.com, got %q", rec.PrimaryDomain())
	}
	if !slices.Equal(rec.Domains(), []string{"https://example.com"}) {
		t.Errorf("unexpected Domains: %v", rec.Domains())
	}
	if len(rec.Chain()) != 2 {
		t.Errorf("expected 2 certificates in chain (leaf + intermediate), got %d", len(rec.Chain()))
	}
	if rec.SerialNumber() != "1234ABCD" {
		t.Errorf("expected SerialNumber 1234ABCD, got %q", rec.SerialNumber())
	}
	if rec.Tags()["env"] != "prod" {
		t.Errorf("expected isolated tag env=prod, got %v", rec.Tags())
	}
	if rec.NotBefore().IsZero() || rec.NotAfter().IsZero() || !rec.NotAfter().After(rec.NotBefore()) {
		t.Errorf("invalid validity window: NotBefore=%v NotAfter=%v", rec.NotBefore(), rec.NotAfter())
	}
}

func TestRecord_TagsAndSnapshotIsolation(t *testing.T) {
	chainPEM, key := mustChainPEM(t, []string{"example.com", "https://example.com"}, "example.com")
	rec, err := NewRecord(
		"https://letsencrypt.org",
		"https://letsencrypt.org",
		chainPEM,
		key,
		map[string]string{"env": "staging"},
	)
	if err != nil {
		t.Fatalf("NewRecord: %v", err)
	}

	if !rec.MatchesTags(map[string]string{"env": "staging"}) {
		t.Error("expected MatchesTags to match env=staging")
	}
	if rec.MatchesTags(map[string]string{"env": "prod"}) {
		t.Error("expected MatchesTags not to match env=prod")
	}

	beforeUpdate := rec.UpdatedAt()
	time.Sleep(5 * time.Millisecond)
	rec.SetTags(map[string]string{"service": "web"})

	if !rec.MatchesTags(map[string]string{"env": "staging", "service": "web"}) {
		t.Errorf("expected merged tags after SetTags, got %v", rec.Tags())
	}
	if !rec.UpdatedAt().After(beforeUpdate) {
		t.Error("expected UpdatedAt to advance after SetTags")
	}

	// Mutating returned slice/map from getters must not mutate internal state
	d := rec.Domains()
	d[0] = "https://example.com"
	if rec.PrimaryDomain() != "example.com" {
		t.Error("mutating Domains() slice leaked into Record")
	}
}

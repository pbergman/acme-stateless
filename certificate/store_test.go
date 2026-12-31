package certificate

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"io/fs"
	"iter"
	"maps"
	"math/big"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pbergman/acme-stateless/model"
)

type memStorage struct {
	mu     sync.RWMutex
	prefix string
	files  map[string][]byte
}

func newMemStorage() *memStorage {
	return &memStorage{files: make(map[string][]byte)}
}

func (m *memStorage) key(name string) string {
	if m.prefix == "" {
		return name
	}
	return m.prefix + "/" + name
}

func (m *memStorage) WithNamespace(ns ...string) model.Storage {
	if len(ns) == 0 {
		return m
	}
	prefix := strings.Join(ns, "/")
	if m.prefix != "" {
		prefix = m.prefix + "/" + prefix
	}
	return &memStorage{
		prefix: prefix,
		files:  m.files,
	}
}

func (m *memStorage) Store(_ context.Context, name string, r io.Reader) error {
	data, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.files[m.key(name)] = data
	return nil
}

func (m *memStorage) Load(_ context.Context, name string) (io.ReadCloser, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	data, ok := m.files[m.key(name)]
	if !ok {
		return nil, fs.ErrNotExist
	}
	return io.NopCloser(bytes.NewReader(slices.Clone(data))), nil
}

func (m *memStorage) Delete(_ context.Context, name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := m.key(name)
	if _, ok := m.files[k]; !ok {
		return fs.ErrNotExist
	}
	delete(m.files, k)
	return nil
}

func (m *memStorage) All(ctx context.Context) iter.Seq2[string, error] {
	return func(yield func(string, error) bool) {
		m.mu.RLock()
		names := slices.Collect(maps.Keys(m.files))
		m.mu.RUnlock()

		slices.Sort(names)
		prefix := ""
		if m.prefix != "" {
			prefix = m.prefix + "/"
		}
		for _, full := range names {
			if err := ctx.Err(); err != nil {
				yield("", err)
				return
			}
			if prefix != "" {
				if !strings.HasPrefix(full, prefix) {
					continue
				}
				full = strings.TrimPrefix(full, prefix)
			}
			if !yield(full, nil) {
				return
			}
		}
	}
}

func mustTestCertRecord(t *testing.T, domains []string, accountKID string, tags map[string]string) *Record {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatalf("generate serial: %v", err)
	}

	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: domains[0],
		},
		DNSNames:              domains,
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(90 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create self-signed cert: %v", err)
	}

	chainPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})

	rec, err := NewRecord(
		"https://letsencrypt.org",
		accountKID,
		chainPEM,
		key,
		tags,
	)
	if err != nil {
		t.Fatalf("NewRecord: %v", err)
	}
	return rec
}

func TestNewStore_NilBackend(t *testing.T) {
	if _, err := NewStore(nil); err == nil {
		t.Fatal("expected error when backend is nil, got nil")
	}
}

func TestRecord_MarshalAndUnmarshalRoundTrip(t *testing.T) {
	orig := mustTestCertRecord(t,
		[]string{"example.com", "https://example.com"},
		"https://letsencrypt.org",
		map[string]string{"env": "prod", "service": "web"},
	)

	var buf bytes.Buffer
	if err := MarshalRecord(&buf, orig); err != nil {
		t.Fatalf("MarshalRecord: %v", err)
	}

	decoded, err := UnmarshalPEM(&buf)
	if err != nil {
		t.Fatalf("UnmarshalPEM: %v", err)
	}

	if decoded.PrimaryDomain() != "example.com" {
		t.Fatalf("expected PrimaryDomain example.com, got %q", decoded.PrimaryDomain())
	}
	if !slices.Equal(decoded.Domains(), []string{"example.com", "https://example.com"}) {
		t.Fatalf("unexpected Domains: %v", decoded.Domains())
	}
	if decoded.AccountKID() != orig.AccountKID() {
		t.Fatalf("expected AccountKID %q, got %q", orig.AccountKID(), decoded.AccountKID())
	}
	if decoded.SerialNumber() != orig.SerialNumber() {
		t.Fatalf("expected SerialNumber %q, got %q", orig.SerialNumber(), decoded.SerialNumber())
	}
	if decoded.Tags()["service"] != "web" {
		t.Fatalf("expected tag service=web, got %v", decoded.Tags())
	}
}

func TestStore_SaveGetAndPreserveCreatedAt(t *testing.T) {
	ctx := context.Background()
	store, err := NewStore(newMemStorage())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	kid := "https://letsencrypt.org"
	rec1 := mustTestCertRecord(t, []string{"https://example.com"}, kid, map[string]string{"env": "prod"})

	if err := store.Save(ctx, rec1); err != nil {
		t.Fatalf("Save initial: %v", err)
	}

	// Verify case-insensitive domain lookup
	loaded1, err := store.GetByDomain(ctx, "https://example.com")
	if err != nil {
		t.Fatalf("GetByDomain: %v", err)
	}
	if loaded1.PrimaryDomain() != "https://example.com" {
		t.Fatalf("expected primary domain https://example.com, got %q", loaded1.PrimaryDomain())
	}
	if loaded1.CreatedAt().IsZero() {
		t.Fatal("expected non-zero CreatedAt after Save")
	}

	// Overwrite with renewed cert and updated tags; CreatedAt should be preserved
	time.Sleep(5 * time.Millisecond)
	rec2 := mustTestCertRecord(t, []string{"https://example.com", "https://example.com"}, kid, map[string]string{"env": "prod", "service": "mail"})
	if err := store.Save(ctx, rec2); err != nil {
		t.Fatalf("Save overwrite: %v", err)
	}

	loaded2, err := store.GetByDomain(ctx, "https://example.com")
	if err != nil {
		t.Fatalf("GetByDomain after overwrite: %v", err)
	}
	if !loaded2.CreatedAt().Equal(loaded1.CreatedAt()) {
		t.Fatalf("expected CreatedAt %v to be preserved, got %v", loaded1.CreatedAt(), loaded2.CreatedAt())
	}
	if len(loaded2.Domains()) != 2 {
		t.Fatalf("expected 2 SANs after renewal, got %v", loaded2.Domains())
	}
	if loaded2.Tags()["service"] != "mail" {
		t.Fatalf("expected updated tag service=mail, got %v", loaded2.Tags())
	}
}

func TestStore_AllAndEarlyBreak(t *testing.T) {
	ctx := context.Background()
	backend := newMemStorage()
	_ = backend.Store(ctx, "ignore.txt", bytes.NewBufferString("not a pem"))

	store, err := NewStore(backend)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	kid := "https://letsencrypt.org/cert/v1"
	for _, domain := range []string{"https://example.com", "https://example.com/v1", "*.example.com"} {
		if err := store.Save(ctx, mustTestCertRecord(t, []string{domain}, kid, nil)); err != nil {
			t.Fatalf("Save %s: %v", domain, err)
		}
	}

	var got []string
	for rec, err := range store.All(ctx) {
		if err != nil {
			t.Fatalf("All error: %v", err)
		}
		got = append(got, rec.PrimaryDomain())
	}
	if len(got) != 3 {
		t.Fatalf("expected 3 records, got %d (%v)", len(got), got)
	}

	count := 0
	for _, err := range store.All(ctx) {
		if err != nil {
			t.Fatalf("All early break error: %v", err)
		}
		count++
		break
	}
	if count != 1 {
		t.Fatalf("expected 1 iteration before break, got %d", count)
	}
}

func TestStore_FindByTags(t *testing.T) {
	ctx := context.Background()
	store, err := NewStore(newMemStorage())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	kid := "https://letsencrypt.org"
	_ = store.Save(ctx, mustTestCertRecord(t, []string{"https://example.com/v1"}, kid, map[string]string{"env": "prod", "service": "web"}))
	_ = store.Save(ctx, mustTestCertRecord(t, []string{"https://example.com/v2"}, kid, map[string]string{"env": "prod", "service": "mail"}))
	_ = store.Save(ctx, mustTestCertRecord(t, []string{"https://example.com/v3"}, kid, map[string]string{"env": "staging", "service": "web"}))

	var matched []string
	for rec, err := range store.FindByTags(ctx, map[string]string{"env": "prod", "service": "web"}) {
		if err != nil {
			t.Fatalf("FindByTags error: %v", err)
		}
		matched = append(matched, rec.PrimaryDomain())
	}

	if len(matched) != 1 || matched[0] != "https://example.com/v1" {
		t.Fatalf("expected [https://example.com/v1], got %v", matched)
	}
}

func TestStore_Delete(t *testing.T) {
	ctx := context.Background()
	store, err := NewStore(newMemStorage())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	kid := "https://letsencrypt.org"
	if err := store.Save(ctx, mustTestCertRecord(t, []string{"https://example.com"}, kid, nil)); err != nil {
		t.Fatalf("Save: %v", err)
	}

	if err := store.Delete(ctx, "https://example.com"); err != nil {
		t.Fatalf("Delete: %v", err)
	}

	if _, err := store.GetByDomain(ctx, "https://example.com"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("expected fs.ErrNotExist after Delete, got %v", err)
	}
}

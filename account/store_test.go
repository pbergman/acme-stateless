package account

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"io"
	"io/fs"
	"iter"
	"maps"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/mholt/acmez/v3/acme"
	"github.com/pbergman/acme-stateless/model"
)

// memStorage is an in-memory mock of model.Storage for unit testing.
type memStorage struct {
	mu    sync.RWMutex
	files map[string][]byte
}

func newMemStorage() *memStorage {
	return &memStorage{files: make(map[string][]byte)}
}

func (m *memStorage) WithNamespace(ns ...string) model.Storage {
	return m
}

func (m *memStorage) Store(_ context.Context, name string, r io.Reader) error {
	data, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.files[name] = data
	return nil
}

func (m *memStorage) Load(_ context.Context, name string) (io.ReadCloser, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	data, ok := m.files[name]
	if !ok {
		return nil, fs.ErrNotExist
	}
	return io.NopCloser(bytes.NewReader(slices.Clone(data))), nil
}

func (m *memStorage) Delete(_ context.Context, name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.files[name]; !ok {
		return fs.ErrNotExist
	}
	delete(m.files, name)
	return nil
}

func (m *memStorage) All(ctx context.Context) iter.Seq2[string, error] {
	return func(yield func(string, error) bool) {
		m.mu.RLock()
		names := slices.Collect(maps.Keys(m.files))
		m.mu.RUnlock()

		slices.Sort(names)
		for _, name := range names {
			if err := ctx.Err(); err != nil {
				yield("", err)
				return
			}
			if !yield(name, nil) {
				return
			}
		}
	}
}

func mustTestRecord(t *testing.T, kid string, tags map[string]string) *Record {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	rec, err := NewRecord(
		"https://letsencrypt.org",
		acme.Account{
			Location:   kid,
			Status:     "valid",
			PrivateKey: key,
		},
		tags,
	)
	if err != nil {
		t.Fatalf("new record: %v", err)
	}
	return rec
}

func TestNewStore_NilBackend(t *testing.T) {
	if _, err := NewStore(nil); err == nil {
		t.Fatal("expected error when backend is nil, got nil")
	}
}

func TestStore_SaveGetAndPreserveCreatedAt(t *testing.T) {
	ctx := context.Background()
	store, err := NewStore(newMemStorage())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	kid := "https://letsencrypt.org/acct/1"
	rec1 := mustTestRecord(t, kid, map[string]string{"env": "prod"})

	if err := store.Save(ctx, rec1); err != nil {
		t.Fatalf("Save initial: %v", err)
	}

	loaded1, err := store.GetByKID(ctx, kid)
	if err != nil {
		t.Fatalf("GetByKID: %v", err)
	}
	if loaded1.KID() != kid {
		t.Fatalf("expected KID %q, got %q", kid, loaded1.KID())
	}
	if loaded1.CreatedAt().IsZero() {
		t.Fatal("expected non-zero CreatedAt after Save")
	}

	// Overwrite with updated tags; CreatedAt should be preserved
	time.Sleep(5 * time.Millisecond)
	rec2 := mustTestRecord(t, kid, map[string]string{"env": "prod", "region": "eu"})
	if err := store.Save(ctx, rec2); err != nil {
		t.Fatalf("Save overwrite: %v", err)
	}

	loaded2, err := store.GetByKID(ctx, kid)
	if err != nil {
		t.Fatalf("GetByKID after overwrite: %v", err)
	}
	if !loaded2.CreatedAt().Equal(loaded1.CreatedAt()) {
		t.Fatalf("expected CreatedAt %v to be preserved, got %v", loaded1.CreatedAt(), loaded2.CreatedAt())
	}
	if loaded2.Tags()["region"] != "eu" {
		t.Fatalf("expected updated tag region=eu, got %v", loaded2.Tags())
	}
}

func TestStore_AllAndEarlyBreak(t *testing.T) {
	ctx := context.Background()
	backend := newMemStorage()
	// Add a non-.pem file to verify All() skips it
	_ = backend.Store(ctx, "ignore.txt", bytes.NewBufferString("not a pem"))

	store, err := NewStore(backend)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	kids := []string{
		"https://letsencrypt.org/acct/1",
		"https://letsencrypt.org/acct/2",
		"https://letsencrypt.org/acct/3",
	}
	for _, kid := range kids {
		if err := store.Save(ctx, mustTestRecord(t, kid, nil)); err != nil {
			t.Fatalf("Save %s: %v", kid, err)
		}
	}

	var got []string
	for rec, err := range store.All(ctx) {
		if err != nil {
			t.Fatalf("All error: %v", err)
		}
		got = append(got, rec.KID())
	}
	if len(got) != 3 {
		t.Fatalf("expected 3 records, got %d (%v)", len(got), got)
	}

	// Verify early break stops cleanly without error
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

	_ = store.Save(ctx, mustTestRecord(t, "https://example.com/acct/1", map[string]string{"env": "prod", "ca": "le"}))
	_ = store.Save(ctx, mustTestRecord(t, "https://example.com/acct/2", map[string]string{"env": "prod", "ca": "zerossl"}))
	_ = store.Save(ctx, mustTestRecord(t, "https://example.com/acct/3", map[string]string{"env": "staging", "ca": "le"}))

	var matched []string
	for rec, err := range store.FindByTags(ctx, map[string]string{"env": "prod", "ca": "le"}) {
		if err != nil {
			t.Fatalf("FindByTags error: %v", err)
		}
		matched = append(matched, rec.KID())
	}

	if len(matched) != 1 || matched[0] != "https://example.com/acct/1" {
		t.Fatalf("expected [https://example.com/acct/1], got %v", matched)
	}
}

func TestStore_Delete(t *testing.T) {
	ctx := context.Background()
	store, err := NewStore(newMemStorage())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	kid := "https://example.com/acct/1"
	if err := store.Save(ctx, mustTestRecord(t, kid, nil)); err != nil {
		t.Fatalf("Save: %v", err)
	}

	if err := store.Delete(ctx, kid); err != nil {
		t.Fatalf("Delete: %v", err)
	}

	if _, err := store.GetByKID(ctx, kid); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("expected fs.ErrNotExist after Delete, got %v", err)
	}
}

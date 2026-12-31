package account

import (
	"bytes"
	"maps"
	"sync"
	"testing"
	"time"

	"github.com/mholt/acmez/v3/acme"
)

func TestNewRecord_Validation(t *testing.T) {
	key, err := GenerateKeyWithAlgorithm("")
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	if _, err := NewRecord("https://ca.example", acme.Account{Location: "https://ca.example"}, nil); err == nil {
		t.Fatal("expected error when PrivateKey is nil")
	}

	if _, err := NewRecord("https://ca.example", acme.Account{PrivateKey: key}, nil); err == nil {
		t.Fatal("expected error when Location (KID) is empty")
	}
}

func TestRecord_AccessorsMutationsAndDefer(t *testing.T) {
	key, err := GenerateKeyWithAlgorithm("")
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	tags := map[string]string{"env": "prod", "region": "eu"}
	rec, err := NewRecord("https://letsencrypt.org", acme.Account{
		Location:   "https://letsencrypt.org",
		Status:     acme.StatusValid,
		PrivateKey: key,
	}, tags)
	if err != nil {
		t.Fatalf("NewRecord failed: %v", err)
	}

	// Mutating input map must not affect Record
	tags["env"] = "mutated"
	if got, ok := rec.Tag("env"); !ok || got != "prod" {
		t.Fatalf("expected tag 'prod', got %q (ok=%v)", got, ok)
	}

	if rec.Directory() != "https://letsencrypt.org" {
		t.Fatalf("unexpected directory: %s", rec.Directory())
	}
	if rec.KID() != "https://letsencrypt.org" {
		t.Fatalf("unexpected KID: %s", rec.KID())
	}
	if rec.Status() != acme.StatusValid {
		t.Fatalf("unexpected status: %s", rec.Status())
	}
	if rec.CreatedAt().IsZero() {
		t.Fatal("expected non-zero CreatedAt")
	}

	// Mutations trigger Defer() and advance UpdatedAt
	initialUpdated := rec.UpdatedAt()
	time.Sleep(5 * time.Millisecond)

	rec.SetStatus(acme.StatusDeactivated)
	if rec.Status() != acme.StatusDeactivated {
		t.Fatalf("expected status deactivated, got %s", rec.Status())
	}
	if !rec.UpdatedAt().After(initialUpdated) {
		t.Fatalf("expected UpdatedAt (%v) to advance past %v", rec.UpdatedAt(), initialUpdated)
	}

	// RotateKey
	newKey, err := GenerateKeyWithAlgorithm("ecdsa-p384")
	if err != nil {
		t.Fatalf("generate p384 key: %v", err)
	}
	rec.RotateKey(newKey)
	if rec.Key() != newKey || rec.Account().PrivateKey != newKey {
		t.Fatal("expected rotated private key in Key() and Account() snapshot")
	}

	// AddTags merges into existing tags
	rec.AddTags(map[string]string{"owner": "ops"})
	if !rec.MatchesTags(map[string]string{"env": "prod", "region": "eu", "owner": "ops"}) {
		t.Fatal("expected record to match merged selector")
	}
	if rec.MatchesTags(map[string]string{"env": "staging"}) {
		t.Fatal("expected record not to match wrong selector value")
	}

	rec.DeleteTags("region")
	if _, ok := rec.Tag("region"); ok {
		t.Fatal("expected 'region' tag to be deleted")
	}

	// SetTags replaces all existing tags
	rec.SetTags(map[string]string{"tier": "edge"})
	if !maps.Equal(rec.Tags(), map[string]string{"tier": "edge"}) {
		t.Fatalf("expected SetTags to replace tags, got %v", rec.Tags())
	}
}

func TestRecord_ConcurrentAccess(t *testing.T) {
	key, _ := GenerateKeyWithAlgorithm("")
	rec, _ := NewRecord("https://ca.example", acme.Account{
		Location:   "https://ca.example",
		Status:     acme.StatusValid,
		PrivateKey: key,
	}, map[string]string{"init": "true"})

	var wg sync.WaitGroup
	for range 25 {
		wg.Add(2)
		go func() {
			defer wg.Done()
			rec.AddTags(map[string]string{"worker": "active"})
			rec.SetStatus(acme.StatusValid)
			var buf bytes.Buffer
			_ = MarshalRecord(&buf, rec)
		}()

		go func() {
			defer wg.Done()
			_ = rec.Tags()
			_ = rec.UpdatedAt()
			_ = rec.Account()
			_ = rec.MatchesTags(map[string]string{"init": "true"})
		}()
	}
	wg.Wait()
}

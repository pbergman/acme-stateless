package certificate

import (
	"context"
	"errors"
	"io"
	"iter"
	"strings"
	"time"

	"github.com/pbergman/acme-stateless/model"
	"github.com/pbergman/acme-stateless/storage"
)

type Store struct {
	inner *storage.RecordStore[model.CertificateRecord]
}

// NewStore initializes a stateless Store backed by the given model.Storage.
func NewStore(backend model.Storage) (*Store, error) {
	inner, err := storage.NewRecordStore(backend, storage.Codec[model.CertificateRecord]{
		Key: func(r model.CertificateRecord) string {
			return normalizeDomain(r.PrimaryDomain())
		},
		Marshal: MarshalRecord,
		Unmarshal: func(r io.Reader) (model.CertificateRecord, error) {
			rec, err := UnmarshalPEM(r)
			if err != nil {
				return nil, err
			}
			return rec, nil
		},
	})
	if err != nil {
		return nil, err
	}

	return &Store{inner: inner}, nil
}

func normalizeDomain(domain string) string {
	return strings.ToLower(strings.TrimSpace(domain))
}

// All streams all stored certificate records directly from the storage backend.
func (s *Store) All(ctx context.Context) iter.Seq2[model.CertificateRecord, error] {
	return s.inner.All(ctx)
}

// GetByDomain loads a single certificate record directly from storage by its primary domain.
func (s *Store) GetByDomain(ctx context.Context, primaryDomain string) (model.CertificateRecord, error) {
	return s.inner.Get(ctx, normalizeDomain(primaryDomain))
}

// FindByTags yields all stored certificate records matching every key-value pair in selector.
func (s *Store) FindByTags(ctx context.Context, selector map[string]string) iter.Seq2[model.CertificateRecord, error] {
	return s.inner.FindByTags(ctx, selector)
}

// Delete removes the certificate record from the storage backend.
func (s *Store) Delete(ctx context.Context, primaryDomain string) error {
	return s.inner.Delete(ctx, normalizeDomain(primaryDomain))
}

// Save persists input to storage, preserving CreatedAt if a record for PrimaryDomain already exists.
func (s *Store) Save(ctx context.Context, input model.CertificateRecord) error {
	if input == nil {
		return errors.New("certificate record cannot be nil")
	}

	sn := snapshotRecord(input)
	if sn.data.PrimaryDomain == "" {
		return errors.New("primary domain is required")
	}
	if sn.key == nil {
		return errors.New("private key is required")
	}
	if len(sn.chain) == 0 {
		return errors.New("certificate chain is required")
	}

	if existing, err := s.GetByDomain(ctx, sn.data.PrimaryDomain); err == nil && existing != nil && !existing.CreatedAt().IsZero() {
		sn.data.CreatedAt = existing.CreatedAt()
	} else if sn.data.CreatedAt.IsZero() {
		sn.data.CreatedAt = time.Now().UTC()
	}

	sn.data.UpdatedAt = time.Now().UTC()

	return s.inner.SaveRaw(ctx, &Record{
		data:  &sn.data,
		key:   sn.key,
		chain: sn.chain,
	})
}

var (
	_ model.CertificateRecord = (*Record)(nil)
	_ model.CertificateStore  = (*Store)(nil)
)

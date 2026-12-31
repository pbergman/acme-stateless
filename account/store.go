package account

import (
	"context"
	"errors"
	"io"
	"iter"
	"time"

	"github.com/pbergman/acme-stateless/model"
	"github.com/pbergman/acme-stateless/storage"
)

type Store struct {
	inner *storage.RecordStore[model.AccountRecord]
}

// NewStore initializes a stateless Store backed by the given model.Storage.
func NewStore(backend model.Storage) (*Store, error) {
	inner, err := storage.NewRecordStore(backend, storage.Codec[model.AccountRecord]{
		Key:     func(r model.AccountRecord) string { return r.KID() },
		Marshal: MarshalRecord,
		Unmarshal: func(r io.Reader) (model.AccountRecord, error) {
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

// All streams all stored ACME account records directly from the storage backend.
func (s *Store) All(ctx context.Context) iter.Seq2[model.AccountRecord, error] {
	return s.inner.All(ctx)
}

// GetByKID loads a single account record directly from storage by its KID.
func (s *Store) GetByKID(ctx context.Context, kid string) (model.AccountRecord, error) {
	return s.inner.Get(ctx, kid)
}

// FindByTags yields all stored account records matching every key-value pair in selector.
func (s *Store) FindByTags(ctx context.Context, selector map[string]string) iter.Seq2[model.AccountRecord, error] {
	return s.inner.FindByTags(ctx, selector)
}

// Delete removes the account from the storage backend.
func (s *Store) Delete(ctx context.Context, kid string) error {
	return s.inner.Delete(ctx, kid)
}

// Save persists input to storage, preserving CreatedAt if a record for KID already exists.
func (s *Store) Save(ctx context.Context, input model.AccountRecord) error {
	if input == nil {
		return errors.New("record cannot be nil")
	}

	sn := snapshotRecord(input)
	if sn.key == nil {
		return errors.New("private key is required")
	}
	if sn.data.KID == "" {
		return errors.New("KID is required")
	}

	if existing, err := s.GetByKID(ctx, sn.data.KID); err == nil && existing != nil && !existing.CreatedAt().IsZero() {
		sn.data.CreatedAt = existing.CreatedAt()
	} else if sn.data.CreatedAt.IsZero() {
		sn.data.CreatedAt = time.Now().UTC()
	}

	return s.inner.SaveRaw(ctx, &Record{data: &sn.data, key: sn.key})
}

var (
	_ model.AccountRecord = (*Record)(nil)
	_ model.AccountStore  = (*Store)(nil)
)

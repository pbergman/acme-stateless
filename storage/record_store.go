package storage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"iter"
	"strings"

	"github.com/pbergman/acme-stateless/model"
)

type TaggedRecord interface {
	Tags() map[string]string
}

type Codec[T TaggedRecord] struct {
	Key       func(T) string
	Marshal   func(io.Writer, T) error
	Unmarshal func(io.Reader) (T, error)
}

type RecordStore[T TaggedRecord] struct {
	backend model.Storage
	codec   Codec[T]
}

func NewRecordStore[T TaggedRecord](backend model.Storage, codec Codec[T]) (*RecordStore[T], error) {
	if backend == nil {
		return nil, errors.New("storage backend cannot be nil")
	}
	return &RecordStore[T]{backend: backend, codec: codec}, nil
}

func (s *RecordStore[T]) nameForKey(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:12]) + ".pem"
}

func (s *RecordStore[T]) load(ctx context.Context, name string) (T, error) {
	var zero T
	rc, err := s.backend.Load(ctx, name)
	if err != nil {
		return zero, err
	}
	defer rc.Close()

	return s.codec.Unmarshal(rc)
}

func (s *RecordStore[T]) All(ctx context.Context) iter.Seq2[T, error] {
	return func(yield func(T, error) bool) {
		var zero T
		for name, err := range s.backend.All(ctx) {
			if err != nil {
				yield(zero, fmt.Errorf("iterate stored records: %w", err))
				return
			}
			if !strings.HasSuffix(name, ".pem") {
				continue
			}

			rec, err := s.load(ctx, name)
			if err != nil {
				if !yield(zero, fmt.Errorf("load %s: %w", name, err)) {
					return
				}
				continue
			}

			if !yield(rec, nil) {
				return
			}
		}
	}
}

func (s *RecordStore[T]) Get(ctx context.Context, key string) (T, error) {
	return s.load(ctx, s.nameForKey(key))
}

func (s *RecordStore[T]) SaveRaw(ctx context.Context, rec T) error {
	key := s.codec.Key(rec)
	if key == "" {
		return errors.New("record key cannot be empty")
	}

	var buf bytes.Buffer
	if err := s.codec.Marshal(&buf, rec); err != nil {
		return err
	}

	return s.backend.Store(ctx, s.nameForKey(key), &buf)
}

func (s *RecordStore[T]) FindByTags(ctx context.Context, selector map[string]string) iter.Seq2[T, error] {
	return func(yield func(T, error) bool) {
		var zero T
		for rec, err := range s.All(ctx) {
			if err != nil {
				if !yield(zero, err) {
					return
				}
				continue
			}
			if matchesTags(rec.Tags(), selector) {
				if !yield(rec, nil) {
					return
				}
			}
		}
	}
}

func (s *RecordStore[T]) Delete(ctx context.Context, key string) error {
	return s.backend.Delete(ctx, s.nameForKey(key))
}

func matchesTags(tags, selector map[string]string) bool {
	for k, v := range selector {
		if actual, ok := tags[k]; !ok || actual != v {
			return false
		}
	}
	return true
}

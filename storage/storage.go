package storage

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/pbergman/acme-stateless/model"
	"github.com/pbergman/acme-stateless/mutex"
)

type storage struct {
	mutex.Lock
	factory   model.StorageFactory
	instances map[string]model.Storage
}

func (s *storage) new(ctx context.Context, u string) (model.Storage, error) {
	store, err := s.factory(ctx, u)

	if err != nil {
		return nil, err
	}

	if s.instances == nil {
		s.instances = make(map[string]model.Storage)
	}

	s.instances[u] = store

	return store, nil
}

func (s *storage) open(ctx context.Context, u string) (model.Storage, error) {
	return mutex.WriteErr(s, func(s *storage) (model.Storage, error) {

		if existing, ok := s.instances[u]; ok {
			return existing, nil
		}

		return s.new(ctx, u)
	})
}

func (s *storage) close() error {
	return mutex.Write(s, func(s *storage) error {
		defer clear(s.instances)

		var errs []error

		for dsn, store := range s.instances {
			if c, ok := store.(io.Closer); ok {
				if err := c.Close(); err != nil {
					errs = append(errs, fmt.Errorf("%s: %w", dsn, err))
				}
			}
		}

		return errors.Join(errs...)
	})
}

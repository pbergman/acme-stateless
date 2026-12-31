//go:build memory

package memory

import (
	"bytes"
	"context"
	"io"
	"iter"
	"maps"
	"slices"
	"strings"

	"github.com/pbergman/acme-stateless/model"
	"github.com/pbergman/acme-stateless/mutex"
	"github.com/pbergman/acme-stateless/storage"
)

// memory implements a thread-safe ephemeral in-memory Storage backend.
type memory struct {
	mutex.RWLock
	data map[string]map[string][]byte // namespace -> name -> payload
}

// Open initializes a memory storage backend from a memory:// URL.
func Open(_ context.Context, _ string) (model.Storage, error) {
	return &memory{data: make(map[string]map[string][]byte)}, nil
}

func memoryNamespace(ctx context.Context) string {
	return strings.Join(storage.NamespaceFromContext(ctx), "/")
}

func (m *memory) Load(ctx context.Context, name string) (io.ReadCloser, error) {
	return mutex.ReadErr(m, func(m *memory) (io.ReadCloser, error) {
		raw, ok := m.data[memoryNamespace(ctx)][name]
		if !ok {
			return nil, storage.ErrNotFound
		}
		return io.NopCloser(bytes.NewReader(bytes.Clone(raw))), nil
	})
}

func (m *memory) Store(ctx context.Context, name string, data io.Reader) error {
	raw, err := io.ReadAll(data)
	if err != nil {
		return err
	}

	mutex.Exec(m, func(m *memory) {
		ns := memoryNamespace(ctx)
		if m.data[ns] == nil {
			m.data[ns] = make(map[string][]byte)
		}
		m.data[ns][name] = raw
	})
	return nil
}

func (m *memory) Delete(ctx context.Context, name string) error {
	mutex.Exec(m, func(m *memory) {
		ns := memoryNamespace(ctx)
		if bucket := m.data[ns]; bucket != nil {
			delete(bucket, name)
			if len(bucket) == 0 {
				delete(m.data, ns)
			}
		}
	})
	return nil
}

func (m *memory) All(ctx context.Context) iter.Seq2[string, error] {
	names := mutex.Read(m, func(m *memory) []string {
		return slices.Sorted(maps.Keys(m.data[memoryNamespace(ctx)]))
	})

	return func(yield func(string, error) bool) {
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

func (m *memory) WithNamespace(ns ...string) model.Storage {
	return storage.NewNamespaceStorage(m, ns...)
}

var _ model.Storage = (*memory)(nil)

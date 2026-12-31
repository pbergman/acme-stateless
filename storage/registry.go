package storage

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/pbergman/acme-stateless/model"
	"github.com/pbergman/acme-stateless/mutex"
)

type Registry struct {
	mutex.RWLock
	storages map[string]*storage
}

// NewRegistry returns an initialized Registry.
func NewRegistry() *Registry {
	return &Registry{
		storages: make(map[string]*storage),
	}
}

// Register binds a URL scheme (e.g. "file", "memory", "mysql") to a StorageFactory.
func (r *Registry) Register(scheme string, driver model.StorageFactory) {
	mutex.Exec(r, func(r *Registry) {
		if r.storages == nil {
			r.storages = make(map[string]*storage)
		}
		r.storages[scheme] = &storage{
			factory: driver,
		}
	})
}

// Schemes returns a sorted list of registered scheme names.
func (r *Registry) Schemes() []string {
	return slices.Sorted(maps.Keys(r.storages))
}

// Open parses a DSN and initializes a new Storage instance, tracking it for Close().
func (r *Registry) Open(ctx context.Context, dsn string) (model.Storage, error) {

	if dsn == "" {
		return nil, errors.New("storage DSN cannot be empty")
	}

	scheme, _, ok := strings.Cut(dsn, "://")

	if !ok || scheme == "" {
		return nil, fmt.Errorf("storage DSN %q is missing a scheme (available: %s)", dsn, strings.Join(r.Schemes(), ", "))
	}

	if drv := mutex.Read(r, func(r *Registry) *storage { return r.storages[scheme] }); drv != nil {
		return drv.open(ctx, dsn)
	}

	return nil, fmt.Errorf("unknown storage driver %q (available: %s)", scheme, strings.Join(r.Schemes(), ", "))
}

// Close closes all opened storage instances across every registered scheme.
func (r *Registry) Close() error {

	drivers := mutex.Read(r, func(r *Registry) []*storage {
		return slices.Collect(maps.Values(r.storages))
	})

	var errs []error

	for _, drv := range drivers {
		if err := drv.close(); err != nil {
			errs = append(errs, err)
		}
	}

	return errors.Join(errs...)
}

package storage

import (
	"context"
	"io"
	"iter"
	"slices"

	"github.com/pbergman/acme-stateless/model"
)

type contextKey string

const namespaceKey contextKey = "storage.namespace"

// ContextWithNamespace appends one or more namespace segments to ctx.
func ContextWithNamespace(ctx context.Context, ns ...string) context.Context {

	var namespaces = cleanNamespace(ns)

	if len(namespaces) == 0 {
		return ctx
	}

	return context.WithValue(ctx, namespaceKey, slices.Concat(NamespaceFromContext(ctx), namespaces))
}

// NamespaceFromContext returns a copy of the namespace segments stored in ctx.
func NamespaceFromContext(ctx context.Context) []string {

	if ctx == nil {
		return nil
	}

	ns, _ := ctx.Value(namespaceKey).([]string)

	return slices.Clone(ns)
}

// NamespaceStorage injects namespace segments into ctx before delegating to the inner Storage.
type NamespaceStorage struct {
	ns      []string
	storage model.Storage
}

func NewNamespaceStorage(inner model.Storage, ns ...string) model.Storage {
	var namespace = cleanNamespace(ns)

	if len(namespace) == 0 {
		return inner
	}

	if existing, ok := inner.(*NamespaceStorage); ok {
		return &NamespaceStorage{
			ns:      slices.Concat(existing.ns, namespace),
			storage: existing.storage,
		}
	}

	return &NamespaceStorage{
		ns:      namespace,
		storage: inner,
	}
}

func (n *NamespaceStorage) scopedCtx(ctx context.Context) context.Context {
	return ContextWithNamespace(ctx, n.ns...)
}

func (n *NamespaceStorage) Load(ctx context.Context, name string) (io.ReadCloser, error) {
	return n.storage.Load(n.scopedCtx(ctx), name)
}

func (n *NamespaceStorage) Store(ctx context.Context, name string, data io.Reader) error {
	return n.storage.Store(n.scopedCtx(ctx), name, data)
}

func (n *NamespaceStorage) Delete(ctx context.Context, name string) error {
	return n.storage.Delete(n.scopedCtx(ctx), name)
}

func (n *NamespaceStorage) All(ctx context.Context) iter.Seq2[string, error] {
	return n.storage.All(n.scopedCtx(ctx))
}

func (n *NamespaceStorage) WithNamespace(ns ...string) model.Storage {
	return NewNamespaceStorage(n, ns...)
}

func cleanNamespace(namespace []string) []string {
	return slices.DeleteFunc(slices.Clone(namespace), func(s string) bool {
		return s == "" || s == "." || s == ".."
	})
}

var _ model.Storage = (*NamespaceStorage)(nil)

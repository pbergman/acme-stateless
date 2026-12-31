package model

import (
	"context"
	"io"
	"iter"
)

type Storage interface {
	Load(ctx context.Context, name string) (io.ReadCloser, error)
	Store(ctx context.Context, name string, data io.Reader) error
	Delete(ctx context.Context, name string) error
	All(ctx context.Context) iter.Seq2[string, error]
	WithNamespace(ns ...string) Storage
}

type StorageFactory func(ctx context.Context, dsn string) (Storage, error)

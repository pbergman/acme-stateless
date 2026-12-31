//go:build !no_file

package file

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"iter"
	"os"
	"path/filepath"
	"strings"

	"github.com/pbergman/acme-stateless/model"
	"github.com/pbergman/acme-stateless/pathutil"
	"github.com/pbergman/acme-stateless/storage"
)

// file implements Storage on a local or network-mounted directory.
type file struct {
	base string
}

// Open parses a file:// URL (supporting file:///path and file://~/path)
// and initializes a file storage backend.
func Open(_ context.Context, dsn string) (model.Storage, error) {
	var dir = strings.TrimPrefix(dsn, "file://")

	if err := pathutil.Expand(&dir); err != nil {
		return nil, err
	}

	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}

	return &file{base: dir}, nil
}

// namespaceDir returns the directory for the active namespace in ctx (e.g. <dir>/accounts/prod).
func (f *file) dir(ctx context.Context) string {
	var namespace = storage.NamespaceFromContext(ctx)

	if len(namespace) == 0 {
		return f.base
	}

	var out strings.Builder

	out.WriteString(f.base)

	if f.base != string(filepath.Separator) {
		out.WriteByte(filepath.Separator)
	}

	for _, n := range namespace {
		out.WriteString(n)
		out.WriteByte(filepath.Separator)
	}

	return out.String()
}

func (f *file) resolve(ctx context.Context, name string) string {
	return filepath.Join(f.dir(ctx), filepath.Base(name))
}

func (f *file) Load(ctx context.Context, name string) (io.ReadCloser, error) {
	file, err := os.Open(f.resolve(ctx, name))

	if errors.Is(err, fs.ErrNotExist) {
		return nil, storage.ErrNotFound
	}

	return file, err
}

func (f *file) Store(ctx context.Context, name string, data io.Reader) error {
	var (
		dir    = f.dir(ctx)
		target = filepath.Join(dir, filepath.Base(name))
	)

	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}

	tmp, err := os.CreateTemp(dir, ".tmp-*")

	if err != nil {
		return err
	}

	defer tmp.Close()
	defer os.Remove(tmp.Name())

	if _, err := io.Copy(tmp, data); err != nil {
		return err
	}

	if err := os.Rename(tmp.Name(), target); err != nil {
		return err
	}

	return nil
}

func (f *file) Delete(ctx context.Context, name string) error {

	if err := os.Remove(filepath.Join(f.dir(ctx), filepath.Base(name))); err != nil {

		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}

		return err
	}

	return nil
}

func (f *file) All(ctx context.Context) iter.Seq2[string, error] {
	return func(yield func(string, error) bool) {
		entries, err := os.ReadDir(f.dir(ctx))

		if errors.Is(err, fs.ErrNotExist) {
			return
		}

		if err != nil {
			yield("", err)
			return
		}

		for _, entry := range entries {

			if ctxErr := ctx.Err(); ctxErr != nil {
				yield("", ctxErr)
				return
			}

			if entry.IsDir() || strings.HasPrefix(entry.Name(), ".tmp-") {
				continue
			}

			if !yield(entry.Name(), nil) {
				return
			}
		}
	}
}

func (f *file) WithNamespace(ns ...string) model.Storage {
	return storage.NewNamespaceStorage(f, ns...)
}

var _ model.Storage = (*file)(nil)

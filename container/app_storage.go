package container

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/pbergman/acme-stateless/account"
	"github.com/pbergman/acme-stateless/certificate"
	"github.com/pbergman/acme-stateless/model"
	"github.com/pbergman/acme-stateless/mutex"
	"github.com/pbergman/acme-stateless/pathutil"
)

func (a *App) dsn() (string, error) {

	var dsn = strings.TrimSpace(a.StorageDSN())

	if dsn == "" {
		return "", fmt.Errorf("storage configuration is empty (expected a <scheme>:// DSN or path to a DSN file; available schemes: %s)", strings.Join(a.registry.Schemes(), ", "))
	}

	// If it already contains "://", treat it directly as a DSN rather than a file path.
	if scheme, _, ok := strings.Cut(dsn, "://"); ok {

		if !slices.Contains(a.registry.Schemes(), scheme) {
			return "", fmt.Errorf("unsupported storage driver %q (available: %s)", scheme, strings.Join(a.registry.Schemes(), ", "))
		}

		return dsn, nil
	}

	var file = dsn

	if err := pathutil.Expand(&file); err != nil {
		return "", fmt.Errorf("expand storage DSN file path %q: %w", dsn, err)
	}

	info, err := os.Stat(file)

	if err != nil {

		if errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("storage DSN file %q does not exist (pass a valid file path or a <scheme>:// DSN; available schemes: %s)", file, strings.Join(a.registry.Schemes(), ", "))
		}

		return "", fmt.Errorf("access storage DSN file %q: %w", file, err)
	}

	if info.IsDir() {
		return "", fmt.Errorf("storage DSN path %q is a directory, expected a file containing a DSN", file)
	}

	content, err := os.ReadFile(file)

	if err != nil {
		return "", fmt.Errorf("read storage DSN file %q: %w", file, err)
	}

	dsn = strings.TrimSpace(string(content))

	if dsn == "" {
		return "", fmt.Errorf("storage DSN file %q is empty", file)
	}

	return dsn, nil
}

func (a *App) RegisterStorage(scheme string, driver model.StorageFactory) {
	a.registry.Register(scheme, driver)
}

func (a *App) Storage() (model.Storage, error) {

	dsn, err := a.dsn()

	if err != nil {
		return nil, err
	}

	return a.registry.Open(context.Background(), dsn)
}

func (a *App) AccountStore() (model.AccountStore, error) {
	return openSubStore(a, func(a *App) *model.AccountStore { return &a.storageAccount }, "accounts", func(s model.Storage) (model.AccountStore, error) {
		return account.NewStore(s)
	})
}

func (a *App) CertificateStore() (model.CertificateStore, error) {
	return openSubStore(a, func(a *App) *model.CertificateStore { return &a.storageCertificate }, "certificates", func(s model.Storage) (model.CertificateStore, error) {
		return certificate.NewStore(s)
	})
}

func openSubStore[T any](a *App, field func(*App) *T, namespace string, ctor func(model.Storage) (T, error)) (T, error) {
	var zero T

	if existing := mutex.Read(a, func(a *App) T { return *field(a) }); any(existing) != nil {
		return existing, nil
	}

	storage, err := a.Storage()

	if err != nil {
		return zero, err
	}

	return mutex.WriteErr(a, func(a *App) (T, error) {
		ptr := field(a)
		if any(*ptr) != nil {
			return *ptr, nil
		}

		created, err := ctor(storage.WithNamespace(namespace))

		if err != nil {
			return zero, fmt.Errorf("open %s store: %w", namespace, err)
		}

		*ptr = created

		return created, nil
	})
}

package model

import (
	"log/slog"

	"github.com/mholt/acmez/v3/acme"
	clientutils "github.com/pbergman/http-client-utils"
)

const (
	OutputNone int = iota
	OutputVerbose
	OutputVeryVerbose
	OutputDebug
)

type AppInterface interface {
	Verbosity() int
	Client(directory string) *acme.Client
	Logger() *slog.Logger
	AccountStore() (AccountStore, error)
	CertificateStore() (CertificateStore, error)
	Storage() (Storage, error)
	BufferPool() *clientutils.BufferPool
}

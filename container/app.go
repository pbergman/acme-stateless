package container

import (
	"context"
	_ "embed"
	"io"
	"log/slog"

	"github.com/alecthomas/kong"
	"github.com/mholt/acmez/v3/acme"
	"github.com/pbergman/acme-stateless/command"
	"github.com/pbergman/acme-stateless/model"
	"github.com/pbergman/acme-stateless/mutex"
	"github.com/pbergman/acme-stateless/storage"
	"github.com/pbergman/http-client-utils"
)

//go:embed app.description.txt
var appDescription string

func NewApp() *App {

	var app = &App{
		registry: storage.NewRegistry(),
		pool:     clientutils.NewBufferPool(),
		main:     &AppCommand{},
	}

	return app
}

type App struct {
	mutex.Lock

	main     *AppCommand
	registry *storage.Registry
	options  []kong.Option
	pool     *clientutils.BufferPool

	storageAccount     model.AccountStore
	storageCertificate model.CertificateStore
	clients            map[string]*acme.Client

	// logger and wrapped logger instance
	logger *slog.Logger
	writer io.Writer
}

func (a *App) BufferPool() *clientutils.BufferPool {
	return mutex.Read(a, func(a *App) *clientutils.BufferPool {
		return a.pool
	})
}

func (a *App) Execute(ctx context.Context) error {

	if a.main == nil {
		a.main = &AppCommand{}
	}

	var options = []kong.Option{
		kong.Name("acme-stateless"),
		kong.Description(command.RenderDescription(appDescription)),
		kong.Groups{
			"account":     "Account Commands:",
			"certificate": "Certificate Commands:",
			"proxy":       "Proxy Commands:",
		},
	}

	if len(a.options) > 0 {
		options = append(options, a.options...)
	}

	var cmd = kong.Parse(a.main, options...)
	cmd.BindTo(ctx, (*context.Context)(nil))
	cmd.Bind(&command.RuntimeContext{a})

	return cmd.Run()
}

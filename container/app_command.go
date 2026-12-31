package container

import (
	"github.com/alecthomas/kong"
	"github.com/pbergman/acme-stateless/command"
	"github.com/pbergman/acme-stateless/command/account"
	"github.com/pbergman/acme-stateless/command/certificate"
	"github.com/pbergman/acme-stateless/command/proxy"
	"github.com/pbergman/acme-stateless/mutex"
)

type AppCommand struct {
	StorageDSN string `name:"storage" aliases:"storage-dsn" short:"S" default:"file://~/.local/share/acme" env:"ACME_STORAGE_DSN" help:"Storage DSN or absolute path (e.g., /run/credentials/...)"`
	Verbose    int    `short:"v" type:"counter" help:"Increase verbosity (-v, -vv, -vvv)."`
	DebugHTTP  bool   `name:"debug-http" help:"Dump raw ACME HTTP requests and responses to stderr for debugging."`

	Version command.VersionCommand `cmd:"" name:"version" help:"Print version and build metadata."`

	//// Account commands (account:*)
	AccountRegister account.RegisterCommand `cmd:"" group:"account" name:"account:register" help:"Register a new ACME account with a Certificate Authority."`
	AccountImport   account.ImportCommand   `cmd:"" group:"account" name:"account:import" help:"Import a portable ACME account PEM or raw private key."`
	AccountExport   account.ExportCommand   `cmd:"" group:"account" name:"account:export" help:"Export a portable ACME account PEM."`
	AccountInspect  account.InspectCommand  `cmd:"" group:"account" name:"account:inspect" help:"Inspect ACME account metadata without exposing private keys."`
	AccountUpdate   account.UpdateCommand   `cmd:"" group:"account" name:"account:update" help:"Update ACME account contacts, rotate keys, or modify local tags."`
	AccountDelete   account.DeleteCommand   `cmd:"" group:"account" name:"account:delete" help:"Remove stored ACME account records and optionally deactivate them at the CA."`

	// Certificate commands
	CertificateRegister certificate.RegisterCommand `cmd:"" group:"certificate" name:"certificate:register" help:"Register a domain and issue its initial TLS certificate via stateless HTTP-01."`
	CertificateRenew    certificate.RenewCommand    `cmd:"" group:"certificate" name:"certificate:renew" help:"Renew stored TLS certificates approaching expiration."`
	CertificateDaemon   certificate.DaemonCommand   `cmd:"" group:"certificate" name:"certificate:daemon" help:"Run a smart-sleep background daemon to automatically renew certificates."`
	CertificateInspect  certificate.InspectCommand  `cmd:"" group:"certificate" name:"certificate:inspect" help:"Inspect stored TLS certificates or standalone PEM chain files."`
	CertificateExport   certificate.ExportCommand   `cmd:"" group:"certificate" name:"certificate:export" help:"Export a portable certificate bundle or split fullchain.pem and privkey.pem files."`
	CertificateImport   certificate.ImportCommand   `cmd:"" group:"certificate" name:"certificate:import" help:"Import a portable certificate bundle or existing fullchain.pem and privkey.pem files."`
	CertificateRevoke   certificate.RevokeCommand   `cmd:"" group:"certificate" name:"certificate:revoke" help:"Revoke a TLS certificate at the Certificate Authority."`
	CertificateDelete   certificate.DeleteCommand   `cmd:"" group:"certificate" name:"certificate:delete" help:"Remove stored TLS certificate records without revoking them at the CA."`

	ProxyTemplate proxy.TemplateCommand `cmd:"" group:"proxy" name:"proxy:template" help:"Generate stateless HTTP-01 challenge responder configs for edge reverse proxies."`
}

func (a *App) DebugHTTP() bool {
	return mutex.Read(a, func(a *App) bool {
		if a.main == nil {
			return false
		}

		return a.main.DebugHTTP
	})
}

func (a *App) Verbosity() int {
	return mutex.Read(a, func(a *App) int {
		if a.main == nil {
			return 0
		}

		return a.main.Verbose
	})
}

func (a *App) StorageDSN() string {

	if a.main == nil {
		return ""
	}

	return a.main.StorageDSN
}

func (a *App) RegisterCommand(name, help, group string, cmd any, tags ...string) {
	mutex.Exec(a, func(a *App) {
		if a.options == nil {
			a.options = make([]kong.Option, 0)
		}

		a.options = append(a.options, kong.DynamicCommand(name, help, group, cmd, tags...))
	})
}

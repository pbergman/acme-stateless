package certificate

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/alecthomas/kong"
	"github.com/pbergman/acme-stateless/certificate"
	"github.com/pbergman/acme-stateless/command"
	"github.com/pbergman/acme-stateless/model"
)

//go:embed register.description.txt
var registerDescription string

type RegisterCommand struct {
	Domains     []string          `arg:"" name:"domain" help:"Domain name(s) to register (first domain becomes the primary identifier)."`
	KID         string            `short:"k" help:"Account KID (Location URL) to bind to this certificate."`
	AccountTags map[string]string `name:"account-tags" short:"A" mapsep:"," help:"Select ACME account by key-value tags (e.g. 'env=prod,ca=letsencrypt')."`
	Algorithm   string            `short:"a" default:"ecdsa-p256" enum:"ecdsa-p256,ecdsa-p384,rsa-2048,rsa-4096" help:"Private key algorithm to generate (${enum})."`
	Profile     string            `short:"p" help:"Optional ACME certificate profile name (e.g. 'classic', 'tlsserver', 'shortlived')."`
	Tags        map[string]string `short:"t" mapsep:"," help:"Key-value tags to attach to the stored certificate (e.g. 'service=web,env=prod')."`
	OutDir      string            `name:"out-dir" short:"o" type:"path" help:"Optional directory to write <out-dir>/<domain>/{fullchain.pem,privkey.pem}."`
	CertFile    string            `name:"cert-file" type:"path" help:"Optional output path for the fullchain PEM (requires --key-file)."`
	KeyFile     string            `name:"key-file" type:"path" help:"Optional output path for the private key PEM (requires --cert-file)."`
	ReloadCmd   []string          `name:"reload-cmd" sep:"none" env:"ACME_RELOAD_CMD" help:"Shell command(s) to run after the certificate is issued (can be repeated)."`
	Force       bool              `short:"f" help:"Overwrite if the primary domain is already registered in storage."`
	Dump        bool              `xor:"mode" help:"Print the portable certificate PEM bundle to stdout without saving to storage."`
	DryRun      bool              `name:"dry-run" short:"n" xor:"mode" help:"Simulate registration without requesting a certificate, writing files, or executing hooks."`
}

func (c *RegisterCommand) Validate() error {
	if c.KID == "" && len(c.AccountTags) == 0 {
		return errors.New("specify --kid (-k) or --account-tags (-A) to select an ACME account")
	}
	if (c.CertFile != "") != (c.KeyFile != "") {
		return errors.New("--cert-file and --key-file must be specified together")
	}
	return nil
}

func (c *RegisterCommand) Help() string {
	return command.RenderDescription(registerDescription)
}

func (c *RegisterCommand) Run(ctx context.Context, rtc *command.RuntimeContext) error {
	log := rtc.Logger()
	primary := c.Domains[0]

	var (
		certStore model.CertificateStore
		err       error
		kids      []string
	)

	if !c.Dump {
		if certStore, err = rtc.CertificateStore(); err != nil {
			return err
		}

		if existing, lookupErr := certStore.GetByDomain(ctx, primary); lookupErr == nil && existing != nil && !c.Force {
			return fmt.Errorf("domain %q is already registered in storage (bound to account %s); use certificate:renew or pass --force (-f) to overwrite", primary, existing.AccountKID())
		}
	}

	if c.KID != "" {
		kids = []string{c.KID}
	}

	accounts, err := rtc.ResolveAccounts(ctx, kids, c.AccountTags)
	if err != nil {
		return err
	}
	if len(accounts) == 0 {
		return errors.New("no matching ACME accounts found")
	}
	if len(accounts) > 1 {
		return fmt.Errorf("matched %d accounts; narrow selection with --kid or --account-tags", len(accounts))
	}

	if c.DryRun {
		log.Info("[dry-run] would register ACME certificate",
			"primary", primary,
			"domains", c.Domains,
			"kid", accounts[0].KID(),
			"directory", accounts[0].Directory(),
			"algorithm", c.Algorithm,
		)
		return rtc.RunHook(ctx, true, c.ReloadCmd...)
	}

	record, err := rtc.IssueCertificate(ctx, accounts[0], c.Domains, c.Algorithm, c.Profile, c.Tags)

	if err != nil {
		return err
	}

	if c.Dump {
		return certificate.MarshalRecord(os.Stdout, record)
	}

	if err := certStore.Save(ctx, record); err != nil {
		return fmt.Errorf("save certificate to storage: %w", err)
	}

	log.Info("registered ACME certificate",
		"primary", record.PrimaryDomain(),
		"domains", record.Domains(),
		"kid", record.AccountKID(),
		"not_after", record.NotAfter().Format(time.RFC3339),
	)

	if err := rtc.WriteCertificateOutputs(record, c.OutDir, c.CertFile, c.KeyFile); err != nil {
		return err
	}

	return rtc.RunHook(ctx, false, c.ReloadCmd...)
}

var (
	_ kong.HelpProvider = (*RegisterCommand)(nil)
)

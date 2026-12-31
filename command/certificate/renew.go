package certificate

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/alecthomas/kong"
	"github.com/pbergman/acme-stateless/command"
	"github.com/pbergman/acme-stateless/model"
)

//go:embed renew.description.txt
var renewDescription string

type RenewCommand struct {
	Domains     []string          `arg:"" optional:"" name:"domain" help:"Specific registered primary domain(s) to check or renew (checks all if omitted)."`
	Tags        map[string]string `short:"t" mapsep:"," help:"Filter stored certificates to renew by key-value tags (e.g. 'env=prod')."`
	RenewBefore time.Duration     `name:"renew-before" default:"720h" env:"ACME_RENEW_BEFORE" help:"Renew certificates expiring within this duration (default: 30 days)."`
	Algorithm   string            `short:"a" default:"preserve" enum:"preserve,ecdsa-p256,ecdsa-p384,rsa-2048,rsa-4096" help:"Private key algorithm for renewed certificate (${enum})."`
	Profile     string            `short:"p" help:"Optional ACME certificate profile name."`
	OutDir      string            `name:"out-dir" short:"o" type:"path" help:"Optional directory to write <out-dir>/<domain>/{fullchain.pem,privkey.pem}."`
	CertFile    string            `name:"cert-file" type:"path" help:"Optional output path for the fullchain PEM (requires --key-file and single domain)."`
	KeyFile     string            `name:"key-file" type:"path" help:"Optional output path for the private key PEM (requires --cert-file and single domain)."`
	ReloadCmd   []string          `name:"reload-cmd" sep:"none" env:"ACME_RELOAD_CMD" help:"Shell command(s) to run if one or more certificates were renewed (can be repeated)."`
	Force       bool              `short:"f" help:"Force renewal even if certificates are not yet due."`
	DryRun      bool              `name:"dry-run" short:"n" help:"Simulate renewal checks without requesting certificates, writing files, or executing hooks."`
}

func (c *RenewCommand) Validate() error {
	if (c.CertFile != "") != (c.KeyFile != "") {
		return errors.New("--cert-file and --key-file must be specified together")
	}
	if c.CertFile != "" && len(c.Domains) != 1 {
		return errors.New("--cert-file and --key-file require exactly one <domain> argument")
	}
	return nil
}

func (c *RenewCommand) Help() string {
	return command.RenderDescription(renewDescription)
}

func (c *RenewCommand) Run(ctx context.Context, rtc *command.RuntimeContext) error {
	log := rtc.Logger()

	certStore, err := rtc.CertificateStore()
	if err != nil {
		return err
	}

	records, err := rtc.ResolveCertificates(ctx, c.Domains, c.Tags)
	if err != nil {
		return err
	}
	if len(records) == 0 {
		log.Info("no matching certificates found in storage")
		return nil
	}

	anyRenewed := false

	for _, rec := range records {
		remaining := time.Until(rec.NotAfter())
		if !c.Force && remaining > c.RenewBefore {
			log.Debug("certificate still valid, skipping renewal",
				"primary", rec.PrimaryDomain(),
				"not_after", rec.NotAfter().Format(time.RFC3339),
				"remaining", remaining.Round(time.Hour),
			)
			continue
		}

		alg := c.Algorithm

		if alg == "" || alg == "preserve" {
			alg = rtc.DetectKeyAlgorithm(rec.PrivateKey())
		}

		if c.DryRun {
			log.Info("[dry-run] would renew ACME certificate",
				"primary", rec.PrimaryDomain(),
				"domains", rec.Domains(),
				"kid", rec.AccountKID(),
				"algorithm", alg,
				"not_after", rec.NotAfter().Format(time.RFC3339),
			)
			anyRenewed = true
			continue
		}

		accounts, err := rtc.ResolveAccounts(ctx, []string{rec.AccountKID()}, nil)
		if err != nil {
			return fmt.Errorf("resolve account %s for %s: %w", rec.AccountKID(), rec.PrimaryDomain(), err)
		}
		if len(accounts) == 0 {
			return fmt.Errorf("bound ACME account %s for %s not found in storage", rec.AccountKID(), rec.PrimaryDomain())
		}

		updated, err := rtc.IssueCertificate(ctx, accounts[0], rec.Domains(), alg, c.Profile, rec.Tags())
		if err != nil {
			return fmt.Errorf("renew %s: %w", rec.PrimaryDomain(), err)
		}

		if err := certStore.Save(ctx, updated); err != nil {
			return fmt.Errorf("save renewed certificate %s: %w", rec.PrimaryDomain(), err)
		}

		log.Info("renewed ACME certificate",
			"primary", updated.PrimaryDomain(),
			"domains", updated.Domains(),
			"serial", updated.SerialNumber(),
			"not_after", updated.NotAfter().Format(time.RFC3339),
		)

		if err := rtc.WriteCertificateOutputs(updated, c.OutDir, c.CertFile, c.KeyFile); err != nil {
			return err
		}

		anyRenewed = true
	}

	if anyRenewed {
		return rtc.RunHook(ctx, c.DryRun, c.ReloadCmd...)
	}

	return nil
}

func (c *RenewCommand) resolveTargets(ctx context.Context, store model.CertificateStore) ([]model.CertificateRecord, error) {
	var records []model.CertificateRecord

	if len(c.Domains) == 0 && len(c.Tags) == 0 {
		for rec, err := range store.All(ctx) {
			if err != nil {
				return nil, err
			}
			records = append(records, rec)
		}
	} else {
		for _, domain := range c.Domains {
			rec, err := store.GetByDomain(ctx, domain)
			if err != nil {
				return nil, fmt.Errorf("lookup certificate %q: %w", domain, err)
			}
			records = append(records, rec)
		}

		if len(c.Tags) > 0 {
			for rec, err := range store.FindByTags(ctx, c.Tags) {
				if err != nil {
					return nil, err
				}
				records = append(records, rec)
			}
		}
	}

	slices.SortFunc(records, func(a, b model.CertificateRecord) int {
		return strings.Compare(a.PrimaryDomain(), b.PrimaryDomain())
	})
	records = slices.CompactFunc(records, func(a, b model.CertificateRecord) bool {
		return a.PrimaryDomain() == b.PrimaryDomain()
	})

	return records, nil
}

var (
	_ kong.HelpProvider = (*RenewCommand)(nil)
)

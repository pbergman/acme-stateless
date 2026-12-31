package certificate

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"os/signal"
	"syscall"
	"time"

	"github.com/alecthomas/kong"
	"github.com/pbergman/acme-stateless/command"
	"github.com/pbergman/acme-stateless/model"
)

//go:embed daemon.description.txt
var daemonDescription string

type DaemonCommand struct {
	Domains       []string          `arg:"" optional:"" name:"domain" help:"Specific registered primary domain(s) to manage (manages all in storage if omitted)."`
	Tags          map[string]string `short:"t" mapsep:"," help:"Filter stored certificates to manage by key-value tags (e.g. 'env=prod')."`
	RenewBefore   time.Duration     `name:"renew-before" default:"720h" env:"ACME_RENEW_BEFORE" help:"Renew certificates expiring within this duration (default: 30 days)."`
	MaxInterval   time.Duration     `name:"max-interval" default:"12h" help:"Maximum sleep interval between storage checks (picks up newly added certificates)."`
	RetryInterval time.Duration     `name:"retry-interval" default:"1h" help:"Wait duration before retrying after a failed renewal attempt."`
	Algorithm     string            `short:"a" default:"preserve" enum:"preserve,ecdsa-p256,ecdsa-p384,rsa-2048,rsa-4096" help:"Private key algorithm for renewed certificate (${enum})."`
	Profile       string            `short:"p" help:"Optional ACME certificate profile name."`
	OutDir        string            `name:"out-dir" short:"o" type:"path" help:"Optional directory to write <out-dir>/<domain>/{fullchain.pem,privkey.pem}."`
	CertFile      string            `name:"cert-file" type:"path" help:"Optional output path for the fullchain PEM (requires --key-file and single domain)."`
	KeyFile       string            `name:"key-file" type:"path" help:"Optional output path for the private key PEM (requires --cert-file and single domain)."`
	ReloadCmd     []string          `name:"reload-cmd" sep:"none" env:"ACME_RELOAD_CMD" help:"Shell command(s) to run after one or more certificates are renewed (can be repeated)."`
}

func (c *DaemonCommand) Validate() error {
	if (c.CertFile != "") != (c.KeyFile != "") {
		return errors.New("--cert-file and --key-file must be specified together")
	}
	if c.CertFile != "" && len(c.Domains) != 1 {
		return errors.New("--cert-file and --key-file require exactly one <domain> argument")
	}
	if c.MaxInterval <= 0 {
		return errors.New("--max-interval must be positive")
	}
	if c.RetryInterval <= 0 {
		return errors.New("--retry-interval must be positive")
	}
	return nil
}

func (c *DaemonCommand) Help() string {
	return command.RenderDescription(daemonDescription)
}

func (c *DaemonCommand) Run(ctx context.Context, rtc *command.RuntimeContext) error {
	ctx, stop := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	log := rtc.Logger()
	certStore, err := rtc.CertificateStore()
	if err != nil {
		return err
	}

	log.Info("starting ACME certificate renewal daemon",
		"renew_before", c.RenewBefore,
		"max_interval", c.MaxInterval,
	)

	for {
		nextWake, err := c.sweep(ctx, rtc, certStore)
		if err != nil {
			if ctx.Err() != nil {
				log.Info("shutting down renewal daemon")
				return nil
			}
			log.Error("renewal sweep encountered errors", "error", err, "retry_in", c.RetryInterval)
			nextWake = c.RetryInterval
		}

		log.Debug("sleeping until next renewal check", "sleep", nextWake.Round(time.Second))

		timer := time.NewTimer(nextWake)
		select {
		case <-ctx.Done():
			timer.Stop()
			log.Info("shutting down renewal daemon")
			return nil
		case <-timer.C:
		}
	}
}

func (c *DaemonCommand) sweep(ctx context.Context, rtc *command.RuntimeContext, certStore model.CertificateStore) (time.Duration, error) {
	log := rtc.Logger()

	records, err := rtc.ResolveCertificates(ctx, c.Domains, c.Tags)
	if err != nil {
		return c.RetryInterval, err
	}

	if len(records) == 0 {
		log.Debug("no matching certificates found in storage")
		return c.MaxInterval, nil
	}

	var (
		anyRenewed bool
		sweepErr   error
		nextSleep  = c.MaxInterval
	)

	for _, rec := range records {
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}

		remaining := time.Until(rec.NotAfter())
		if remaining > c.RenewBefore {
			untilDue := remaining - c.RenewBefore
			if untilDue < nextSleep {
				nextSleep = untilDue
			}
			continue
		}

		alg := c.Algorithm

		if alg == "" || alg == "preserve" {
			alg = rtc.DetectKeyAlgorithm(rec.PrivateKey())
		}

		accounts, err := rtc.ResolveAccounts(ctx, []string{rec.AccountKID()}, nil)
		if err != nil {
			sweepErr = errors.Join(sweepErr, fmt.Errorf("resolve account %s for %s: %w", rec.AccountKID(), rec.PrimaryDomain(), err))
			continue
		}
		if len(accounts) == 0 {
			sweepErr = errors.Join(sweepErr, fmt.Errorf("bound ACME account %s for %s not found in storage", rec.AccountKID(), rec.PrimaryDomain()))
			continue
		}

		updated, err := rtc.IssueCertificate(ctx, accounts[0], rec.Domains(), alg, c.Profile, rec.Tags())
		if err != nil {
			sweepErr = errors.Join(sweepErr, fmt.Errorf("renew %s: %w", rec.PrimaryDomain(), err))
			continue
		}

		if err := certStore.Save(ctx, updated); err != nil {
			sweepErr = errors.Join(sweepErr, fmt.Errorf("save renewed certificate %s: %w", rec.PrimaryDomain(), err))
			continue
		}

		log.Info("renewed ACME certificate",
			"primary", updated.PrimaryDomain(),
			"domains", updated.Domains(),
			"serial", updated.SerialNumber(),
			"not_after", updated.NotAfter().Format(time.RFC3339),
		)

		if err := rtc.WriteCertificateOutputs(updated, c.OutDir, c.CertFile, c.KeyFile); err != nil {
			sweepErr = errors.Join(sweepErr, err)
			continue
		}

		anyRenewed = true

		if untilDue := time.Until(updated.NotAfter()) - c.RenewBefore; untilDue > 0 && untilDue < nextSleep {
			nextSleep = untilDue
		}
	}

	if anyRenewed {
		if err := rtc.RunHook(ctx, false, c.ReloadCmd...); err != nil {
			sweepErr = errors.Join(sweepErr, err)
		}
	}

	if sweepErr != nil {
		return c.RetryInterval, sweepErr
	}

	if nextSleep < time.Minute {
		nextSleep = time.Minute
	}

	return nextSleep, nil
}

var (
	_ kong.HelpProvider = (*DaemonCommand)(nil)
)

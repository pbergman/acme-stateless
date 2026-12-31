package certificate

import (
	"context"
	"crypto"
	_ "embed"
	"errors"
	"fmt"

	"github.com/alecthomas/kong"
	"github.com/mholt/acmez/v3/acme"
	"github.com/pbergman/acme-stateless/command"
)

//go:embed revoke.description.txt
var revokeDescription string

type RevokeCommand struct {
	Domains    []string          `arg:"" optional:"" name:"domain" help:"Primary domain name(s) of the certificate(s) to revoke."`
	Tags       map[string]string `short:"t" mapsep:"," help:"Select certificate(s) to revoke by key-value tags (e.g. 'env=staging')."`
	Reason     string            `short:"r" default:"unspecified" enum:"unspecified,key-compromise,affiliation-changed,superseded,cessation-of-operation" help:"RFC 5280 revocation reason (${enum})."`
	UseCertKey bool              `name:"use-cert-key" help:"Sign the revocation request with the certificate's own private key instead of the bound ACME account key."`
	Delete     bool              `short:"d" help:"Remove the certificate record from storage after revoking it at the CA."`
	Force      bool              `short:"f" help:"Revoke without prompting for confirmation."`
}

func (c *RevokeCommand) Validate() error {
	if len(c.Domains) == 0 && len(c.Tags) == 0 {
		return errors.New("specify <domain> argument(s) or --tags (-t) to select certificate(s) to revoke")
	}
	return nil
}

func (c *RevokeCommand) Help() string {
	return command.RenderDescription(revokeDescription)
}

func (c *RevokeCommand) Run(ctx context.Context, rtc *command.RuntimeContext) error {
	records, err := rtc.ResolveCertificates(ctx, c.Domains, c.Tags)
	if err != nil {
		return err
	}
	if len(records) == 0 {
		return errors.New("no matching ACME certificates found")
	}

	certStore, err := rtc.CertificateStore()
	if err != nil {
		return err
	}

	log := rtc.Logger()
	reasonCode, err := parseRevocationReason(c.Reason)
	if err != nil {
		return err
	}

	for _, rec := range records {
		chain := rec.Chain()
		if len(chain) == 0 {
			return fmt.Errorf("certificate record %s contains no X.509 certificates", rec.PrimaryDomain())
		}

		if !c.Force {
			ok, err := rtc.Confirm(fmt.Sprintf("Permanently REVOKE certificate for %s (serial %s) at %s?", rec.PrimaryDomain(), rec.SerialNumber(), rec.Directory()))
			if err != nil {
				return err
			}
			if !ok {
				log.Info("revocation cancelled", "primary", rec.PrimaryDomain())
				continue
			}
		}

		var (
			acc        acme.Account
			signingKey crypto.Signer
		)

		if c.UseCertKey {
			signingKey = rec.PrivateKey()
		} else {
			accounts, err := rtc.ResolveAccounts(ctx, []string{rec.AccountKID()}, nil)
			if err != nil {
				return fmt.Errorf("resolve account %s for %s: %w", rec.AccountKID(), rec.PrimaryDomain(), err)
			}
			if len(accounts) == 0 {
				return fmt.Errorf("bound ACME account %s for %s not found in storage (retry with --use-cert-key)", rec.AccountKID(), rec.PrimaryDomain())
			}
			acc = acme.Account{
				Location:   accounts[0].KID(),
				PrivateKey: accounts[0].Key(),
			}
			signingKey = accounts[0].Key()
		}

		client := rtc.Client(rec.Directory())
		log.Debug("revoking ACME certificate at CA",
			"primary", rec.PrimaryDomain(),
			"serial", rec.SerialNumber(),
			"reason", c.Reason,
			"use_cert_key", c.UseCertKey,
		)

		if err := client.RevokeCertificate(ctx, acc, chain[0], signingKey, reasonCode); err != nil {
			return fmt.Errorf("revoke certificate %s at CA: %w", rec.PrimaryDomain(), err)
		}

		log.Info("revoked ACME certificate",
			"primary", rec.PrimaryDomain(),
			"serial", rec.SerialNumber(),
			"reason", c.Reason,
		)

		if c.Delete {
			if err := certStore.Delete(ctx, rec.PrimaryDomain()); err != nil {
				return fmt.Errorf("delete revoked certificate %s from storage: %w", rec.PrimaryDomain(), err)
			}
			log.Info("deleted revoked certificate from storage", "primary", rec.PrimaryDomain())
		}
	}

	return nil
}

func parseRevocationReason(reason string) (int, error) {
	switch reason {
	case "unspecified", "":
		return acme.ReasonUnspecified, nil
	case "key-compromise":
		return acme.ReasonKeyCompromise, nil
	case "affiliation-changed":
		return acme.ReasonAffiliationChanged, nil
	case "superseded":
		return acme.ReasonSuperseded, nil
	case "cessation-of-operation":
		return acme.ReasonCessationOfOperation, nil
	default:
		return 0, fmt.Errorf("unsupported revocation reason %q", reason)
	}
}

var (
	_ kong.HelpProvider = (*RevokeCommand)(nil)
)

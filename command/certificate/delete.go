package certificate

import (
	"context"
	_ "embed"
	"errors"
	"fmt"

	"github.com/alecthomas/kong"
	"github.com/pbergman/acme-stateless/command"
)

//go:embed delete.description.txt
var deleteDescription string

type DeleteCommand struct {
	Domains []string          `arg:"" optional:"" name:"domain" help:"Primary domain name(s) of the certificate(s) to remove from storage."`
	Tags    map[string]string `short:"t" mapsep:"," help:"Select certificate(s) to delete by key-value tags (e.g. 'env=staging')."`
	Force   bool              `short:"f" help:"Delete without prompting for confirmation."`
}

func (c *DeleteCommand) Validate() error {
	if len(c.Domains) == 0 && len(c.Tags) == 0 {
		return errors.New("specify <domain> argument(s) or --tags (-t) to select certificate(s) to delete")
	}
	return nil
}

func (c *DeleteCommand) Help() string {
	return command.RenderDescription(deleteDescription)
}

func (c *DeleteCommand) Run(ctx context.Context, rtc *command.RuntimeContext) error {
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

	for _, rec := range records {
		if !c.Force {
			ok, err := rtc.Confirm(fmt.Sprintf("Delete certificate %s from storage?", rec.PrimaryDomain()))
			if err != nil {
				return err
			}
			if !ok {
				log.Info("deletion cancelled", "primary", rec.PrimaryDomain())
				continue
			}
		}

		if err := certStore.Delete(ctx, rec.PrimaryDomain()); err != nil {
			return fmt.Errorf("delete certificate %s from storage: %w", rec.PrimaryDomain(), err)
		}

		log.Info("deleted ACME certificate", "primary", rec.PrimaryDomain())
	}

	return nil
}

var (
	_ kong.HelpProvider = (*DeleteCommand)(nil)
)

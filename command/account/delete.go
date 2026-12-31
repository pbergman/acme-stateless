package account

import (
	"context"
	_ "embed"
	"errors"
	"fmt"

	"github.com/alecthomas/kong"
	"github.com/mholt/acmez/v3/acme"
	"github.com/pbergman/acme-stateless/command"
)

//go:embed delete.description.txt
var deleteDescription string

type DeleteCommand struct {
	KID        []string          `short:"k" help:"Account KID(s) (Location URL) to delete (can be repeated)."`
	Tags       map[string]string `short:"t" mapsep:"," help:"Select account(s) by key-value tags (e.g. 'env=staging,ca=letsencrypt')."`
	Deactivate bool              `help:"Permanently deactivate the account at the ACME CA before removing it from storage."`
	Force      bool              `short:"f" help:"Delete without prompting for confirmation."`
}

func (c *DeleteCommand) Validate() error {
	if len(c.KID) == 0 && len(c.Tags) == 0 {
		return errors.New("specify --kid (-k) or --tags (-t) to select account(s) to delete")
	}
	return nil
}

func (c *DeleteCommand) Help() string {
	return command.RenderDescription(deleteDescription)
}

func (c *DeleteCommand) Run(ctx context.Context, rtc *command.RuntimeContext) error {
	records, err := rtc.ResolveAccounts(ctx, c.KID, c.Tags)
	if err != nil {
		return err
	}

	if len(records) == 0 {
		return errors.New("no matching ACME accounts found")
	}

	store, err := rtc.AccountStore()
	if err != nil {
		return err
	}

	log := rtc.Logger()

	for _, rec := range records {
		if !c.Force {
			prompt := fmt.Sprintf("Delete account %s from storage?", rec.KID())

			if c.Deactivate {
				prompt = fmt.Sprintf("Permanently DEACTIVATE account %s at %s and delete from storage?", rec.KID(), rec.Directory())
			}

			ok, err := rtc.Confirm(prompt)

			if err != nil {
				return err
			}

			if !ok {
				log.Info("deletion cancelled", "kid", rec.KID())
				continue
			}
		}

		if c.Deactivate {
			client := rtc.Client(rec.Directory())
			log.Debug("deactivating ACME account at CA", "kid", rec.KID(), "directory", rec.Directory())

			acc := acme.Account{
				Location:   rec.KID(),
				Status:     acme.StatusDeactivated,
				PrivateKey: rec.Key(),
			}
			if _, err := client.UpdateAccount(ctx, acc); err != nil {
				return fmt.Errorf("deactivate account %s at CA: %w", rec.KID(), err)
			}
		}

		if err := store.Delete(ctx, rec.KID()); err != nil {
			return fmt.Errorf("delete account %s from storage: %w", rec.KID(), err)
		}

		log.Info("deleted ACME account",
			"kid", rec.KID(),
			"deactivated", c.Deactivate,
		)
	}

	return nil
}

var (
	_ kong.HelpProvider = (*DeleteCommand)(nil)
)

package account

import (
	"context"
	"crypto"
	_ "embed"
	"errors"
	"fmt"

	"github.com/alecthomas/kong"
	"github.com/mholt/acmez/v3/acme"
	"github.com/pbergman/acme-stateless/account"
	"github.com/pbergman/acme-stateless/command"
	"github.com/pbergman/acme-stateless/pemutil"
)

//go:embed update.description.txt
var updateDescription string

type UpdateCommand struct {
	KID         string            `short:"k" help:"Account KID (Location URL) to update."`
	Selector    map[string]string `name:"select" short:"s" mapsep:"," help:"Select account by existing key-value tags (e.g. 'env=prod,ca=letsencrypt')."`
	Email       []string          `short:"e" xor:"contacts" help:"Set contact email address(es) at the ACME CA (replaces existing contacts; can be repeated)."`
	ClearEmail  bool              `name:"clear-email" xor:"contacts" help:"Remove all contact email addresses from the ACME account."`
	RolloverKey bool              `name:"rollover-key" help:"Rotate the account private key at the ACME CA (keyChange)."`
	Algorithm   string            `short:"a" default:"ecdsa-p256" enum:"ecdsa-p256,ecdsa-p384,rsa-2048,rsa-4096" help:"Key algorithm to generate during --rollover-key when --new-key is omitted (${enum})."`
	NewKeyFile  string            `name:"new-key" type:"path" help:"Optional path to an existing raw private key PEM (or '-' for stdin) to roll over to."`
	Tags        map[string]string `short:"t" mapsep:"," help:"Add or update key-value tags on the local account record (e.g. 'env=prod,owner=ops')."`
	RemoveTags  []string          `name:"remove-tag" sep:"," help:"Tag key(s) to remove from the local account record (can be repeated)."`
}

func (c *UpdateCommand) Validate() error {
	if c.KID == "" && len(c.Selector) == 0 {
		return errors.New("specify --kid (-k) or --select (-s) to select an account")
	}
	if len(c.Email) == 0 && !c.ClearEmail && !c.RolloverKey && c.NewKeyFile == "" && len(c.Tags) == 0 && len(c.RemoveTags) == 0 {
		return errors.New("nothing to update: specify at least one of --email, --clear-email, --rollover-key, --new-key, --tags, or --remove-tag")
	}
	return nil
}

func (c *UpdateCommand) Help() string {
	return command.RenderDescription(updateDescription)
}

func (c *UpdateCommand) Run(ctx context.Context, rtc *command.RuntimeContext) error {
	var kids []string
	if c.KID != "" {
		kids = []string{c.KID}
	}

	records, err := rtc.ResolveAccounts(ctx, kids, c.Selector)
	if err != nil {
		return err
	}
	if len(records) == 0 {
		return errors.New("no matching ACME accounts found")
	}
	if len(records) > 1 {
		return fmt.Errorf("matched %d accounts; narrow selection with --kid or --select", len(records))
	}

	rec := records[0]

	store, err := rtc.AccountStore()

	if err != nil {
		return err
	}

	log := rtc.Logger()
	client := rtc.Client(rec.Directory())

	acc := acme.Account{
		Location:   rec.KID(),
		Status:     rec.Status(),
		PrivateKey: rec.Key(),
	}

	// 1. Update contact emails at the CA if requested
	if len(c.Email) > 0 || c.ClearEmail {
		contacts := make([]string, 0, len(c.Email))
		for _, email := range c.Email {
			contacts = append(contacts, "mailto:"+email)
		}
		acc.Contact = contacts

		log.Debug("updating ACME account contacts", "kid", rec.KID(), "contacts", contacts)
		updated, err := client.UpdateAccount(ctx, acc)
		if err != nil {
			return fmt.Errorf("update account contacts at CA: %w", err)
		}
		updated.Location = rec.KID() // <-- Preserve KID (Location header isn't returned on UpdateAccount)
		updated.PrivateKey = acc.PrivateKey
		acc = updated
	}

	// 2. Roll over the account private key at the CA if requested
	if c.RolloverKey || c.NewKeyFile != "" {
		newSigner, err := c.resolveNewKey(rtc)
		if err != nil {
			return err
		}

		log.Debug("rolling over ACME account key", "kid", rec.KID())
		if _, err := client.AccountKeyRollover(ctx, acc, newSigner); err != nil {
			return fmt.Errorf("rollover account key at CA: %w", err)
		}
		acc.PrivateKey = newSigner
	}

	// 3. Merge/remove local tags
	mergedTags := make(map[string]string, len(rec.Tags())+len(c.Tags))
	for k, v := range rec.Tags() {
		mergedTags[k] = v
	}
	for _, k := range c.RemoveTags {
		delete(mergedTags, k)
	}
	for k, v := range c.Tags {
		mergedTags[k] = v
	}

	updatedRecord, err := account.NewRecord(rec.Directory(), acc, mergedTags)
	if err != nil {
		return fmt.Errorf("build updated account record: %w", err)
	}

	if err := store.Save(ctx, updatedRecord); err != nil {
		return fmt.Errorf("save updated account: %w", err)
	}

	log.Info("updated ACME account",
		"kid", updatedRecord.KID(),
		"key_rolled_over", c.RolloverKey || c.NewKeyFile != "",
	)

	return nil
}

func (c *UpdateCommand) resolveNewKey(rtc *command.RuntimeContext) (crypto.Signer, error) {
	if c.NewKeyFile != "" {
		input, err := rtc.ReadInput(c.NewKeyFile)
		if err != nil {
			return nil, fmt.Errorf("read new private key: %w", err)
		}
		defer input.Close()

		signer, err := account.ParseRawKey(input)
		if err != nil {
			return nil, fmt.Errorf("parse new private key: %w", err)
		}
		return signer, nil
	}

	signer, err := pemutil.GenerateKey(c.Algorithm)
	if err != nil {
		return nil, fmt.Errorf("generate %s key: %w", c.Algorithm, err)
	}
	return signer, nil
}

var (
	_ kong.HelpProvider = (*UpdateCommand)(nil)
)

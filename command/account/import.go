package account

import (
	"context"
	_ "embed"
	"fmt"
	"io"
	"log/slog"
	"os"

	"github.com/mholt/acmez/v3/acme"
	"github.com/pbergman/acme-stateless/account"
	"github.com/pbergman/acme-stateless/command"
	"github.com/pbergman/acme-stateless/model"
)

//go:embed import.description.txt
var importDescription string

type ImportCommand struct {
	KeyFile      string            `arg:"" required:"" type:"path" help:"Path to PEM file to import (or '-' for stdin). Accepts portable account PEMs or raw private keys."`
	DirectoryURL string            `name:"directory" default:"https://acme-v02.api.letsencrypt.org/directory"`
	Tags         map[string]string `short:"t" help:"Key-value tags to attach or merge (e.g. 'env=prod;ca=letsencrypt')."`
	Force        bool              `short:"f" help:"Overwrite existing account in storage without prompting."`
	Dump         bool              `help:"Dry-run: print the portable PEM to stdout without saving to storage."`
}

func (c *ImportCommand) Help() string {
	return command.RenderDescription(importDescription)
}

func (c *ImportCommand) Run(ctx context.Context, rtc *command.RuntimeContext) error {

	var (
		log    = rtc.Logger()
		store  model.AccountStore
		err    error
		reader io.Reader
		record model.AccountRecord
		closer func() error
	)

	input, err := rtc.ReadInput(c.KeyFile)

	if err != nil {
		return fmt.Errorf("read input: %w", err)
	}

	defer input.Close()

	// Check if input is already a self-contained portable account PEM
	if record, reader, closer = rtc.TryUnmarshalPEM(input); record == nil {

		record, _, err = rtc.UnmarshalRawKey(ctx, reader, c.DirectoryURL)

		if nil != closer {
			defer closer()
		}

		if err != nil {
			return fmt.Errorf("create account record: %w", err)
		}

		record.SetTags(c.Tags)

	} else if len(c.Tags) > 0 {
		record.AddTags(c.Tags)
	}

	if c.Dump {
		return account.MarshalRecord(os.Stdout, record)
	}

	if store, err = rtc.AccountStore(); err != nil {
		return err
	}

	if !c.Force {
		if existing, lookupErr := store.GetByKID(ctx, record.KID()); lookupErr == nil && existing != nil {

			if c.KeyFile == "-" {
				return fmt.Errorf("account %s already exists in storage; pass --force (-f) to overwrite when reading from stdin", record.KID())
			}

			if ok, err := rtc.Confirm(fmt.Sprintf("Account \"%s\" already exists in storage. Overwrite?", record.KID())); false == ok || nil != err {

				if err != nil {
					return err
				}

				log.Info("import cancelled", "kid", record.KID())
				return nil
			}
		}
	}

	if err = store.Save(ctx, record); err != nil {
		return fmt.Errorf("save imported account: %w", err)
	}

	log.Info("imported ACME account", "kid", record.KID(), "status", record.Status(), "tags", rtc.FormatTags(record.Tags()))

	return nil
}

func (c *ImportCommand) raw(ctx context.Context, intput io.Reader, logger *slog.Logger, rtc *command.RuntimeContext) (*account.Record, error) {
	// Otherwise parse as a raw private key and enrich via the ACME CA
	signer, err := account.ParseRawKey(intput)

	if err != nil {
		return nil, fmt.Errorf("parse private key: %w", err)
	}

	var client = rtc.Client(c.DirectoryURL)

	logger.Debug("querying ACME CA for existing account", "directory", c.DirectoryURL)

	acc, err := client.GetAccount(ctx, acme.Account{PrivateKey: signer})

	if err != nil {
		return nil, fmt.Errorf("lookup existing account at CA: %w", err)
	}

	acc.PrivateKey = signer

	return account.NewRecord(c.DirectoryURL, acc, c.Tags)
}

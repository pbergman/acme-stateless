package account

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/alecthomas/kong"
	"github.com/pbergman/acme-stateless/account"
	"github.com/pbergman/acme-stateless/command"
)

//go:embed export.description.txt
var exportDescription string

type ExportCommand struct {
	KID  string            `short:"k" help:"Account KID (Location URL) to export."`
	Tags map[string]string `short:"t" mapsep:"," help:"Select account by key-value tags (e.g. 'env=prod,ca=letsencrypt')."`
	Out  string            `short:"o" type:"path" help:"Write portable PEM to file instead of stdout (created with 0600 permissions)."`
}

func (c *ExportCommand) Validate() error {
	if c.KID == "" && len(c.Tags) == 0 {
		return errors.New("specify --kid (-k) or --tags (-t) to select an account")
	}
	return nil
}

func (c *ExportCommand) Help() string {
	return command.RenderDescription(exportDescription)
}

func (c *ExportCommand) Run(ctx context.Context, rtc *command.RuntimeContext) error {

	var kids []string

	if c.KID != "" {
		kids = []string{c.KID}
	}

	records, err := rtc.ResolveAccounts(ctx, kids, c.Tags)

	if err != nil {
		return err
	}

	if len(records) == 0 {
		return errors.New("no matching ACME accounts found")
	}

	if len(records) > 1 {
		return fmt.Errorf("matched %d accounts; narrow selection with --kid or --tags", len(records))
	}

	var rec = records[0]

	var (
		input  = rtc.BufferPool().Get()
		log    = rtc.Logger()
		output *os.File
	)

	if err := account.MarshalRecord(input, rec); err != nil {
		return fmt.Errorf("marshal portable PEM: %w", err)
	}

	if c.Out != "" {

		output, err = os.OpenFile(c.Out, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)

		if err != nil {
			return err
		}

		defer output.Close()

	} else {
		output = os.Stdout
	}

	log.Info("exported ACME account", "kid", rec.KID(), "file", output.Name())

	if _, err := io.Copy(output, input); err != nil {
		return err
	}

	return nil
}

var (
	_ kong.HelpProvider = (*ExportCommand)(nil)
)

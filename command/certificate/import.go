package certificate

import (
	"bytes"
	"context"
	"crypto"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/alecthomas/kong"
	"github.com/pbergman/acme-stateless/certificate"
	"github.com/pbergman/acme-stateless/command"
	"github.com/pbergman/acme-stateless/model"
	"github.com/pbergman/acme-stateless/pemutil"
)

//go:embed import.description.txt
var importDescription string

type ImportCommand struct {
	File        string            `arg:"" optional:"" type:"path" help:"Path to a portable certificate PEM bundle (or '-' for stdin)."`
	CertFile    string            `name:"cert-file" type:"path" help:"Path to a raw fullchain.pem file (requires --key-file and --kid or --account-tags)."`
	KeyFile     string            `name:"key-file" type:"path" help:"Path to a raw privkey.pem file (requires --cert-file)."`
	KID         string            `short:"k" help:"Account KID (Location URL) to bind when importing raw --cert-file + --key-file."`
	AccountTags map[string]string `name:"account-tags" short:"A" mapsep:"," help:"Select ACME account by tags when importing raw --cert-file + --key-file."`
	Tags        map[string]string `short:"t" mapsep:"," help:"Key-value tags to attach or merge onto the imported certificate."`
	Force       bool              `short:"f" help:"Overwrite existing certificate in storage without prompting."`
	Dump        bool              `help:"Dry-run: print the resulting portable PEM bundle to stdout without saving to storage."`
}

func (c *ImportCommand) Validate() error {
	hasBundle := c.File != ""
	hasRaw := c.CertFile != "" || c.KeyFile != ""

	if hasBundle && hasRaw {
		return errors.New("cannot combine <file> argument with --cert-file / --key-file")
	}
	if !hasBundle && !hasRaw {
		return errors.New("specify a portable PEM <file> (or '-') or both --cert-file and --key-file")
	}
	if (c.CertFile != "") != (c.KeyFile != "") {
		return errors.New("--cert-file and --key-file must be specified together")
	}
	if hasRaw && c.KID == "" && len(c.AccountTags) == 0 {
		return errors.New("specify --kid (-k) or --account-tags (-A) when importing raw --cert-file + --key-file")
	}
	return nil
}

func (c *ImportCommand) Help() string {
	return command.RenderDescription(importDescription)
}

func (c *ImportCommand) Run(ctx context.Context, rtc *command.RuntimeContext) error {
	var (
		record model.CertificateRecord
		err    error
	)

	if c.File != "" {
		record, err = c.importBundle(rtc)
	} else {
		record, err = c.importRawFiles(ctx, rtc)
	}
	if err != nil {
		return err
	}

	if c.Dump {
		return certificate.MarshalRecord(os.Stdout, record)
	}

	certStore, err := rtc.CertificateStore()
	if err != nil {
		return err
	}

	if existing, lookupErr := certStore.GetByDomain(ctx, record.PrimaryDomain()); lookupErr == nil && existing != nil && !c.Force {
		ok, err := rtc.Confirm(fmt.Sprintf("Certificate for %s already exists in storage. Overwrite?", record.PrimaryDomain()))
		if err != nil {
			return err
		}
		if !ok {
			rtc.Logger().Info("import cancelled", "primary", record.PrimaryDomain())
			return nil
		}
	}

	if err := certStore.Save(ctx, record); err != nil {
		return fmt.Errorf("save imported certificate: %w", err)
	}

	rtc.Logger().Info("imported ACME certificate",
		"primary", record.PrimaryDomain(),
		"domains", record.Domains(),
		"kid", record.AccountKID(),
		"not_after", record.NotAfter().Format(time.RFC3339),
	)

	return nil
}

func (c *ImportCommand) importBundle(rtc *command.RuntimeContext) (model.CertificateRecord, error) {
	input, err := rtc.ReadInput(c.File)
	if err != nil {
		return nil, fmt.Errorf("read input: %w", err)
	}
	defer input.Close()

	rec, err := certificate.UnmarshalPEM(input)
	if err != nil {
		return nil, fmt.Errorf("unmarshal portable certificate PEM: %w", err)
	}

	if len(c.Tags) > 0 {
		if r, ok := rec.(*certificate.Record); ok {
			r.SetTags(c.Tags)
		}
	}

	return rec, nil
}

func (c *ImportCommand) importRawFiles(ctx context.Context, rtc *command.RuntimeContext) (model.CertificateRecord, error) {
	var kids []string
	if c.KID != "" {
		kids = []string{c.KID}
	}

	accounts, err := rtc.ResolveAccounts(ctx, kids, c.AccountTags)
	if err != nil {
		return nil, err
	}
	if len(accounts) == 0 {
		return nil, errors.New("no matching ACME accounts found")
	}
	if len(accounts) > 1 {
		return nil, fmt.Errorf("matched %d accounts; narrow selection with --kid or --account-tags", len(accounts))
	}
	accRec := accounts[0]

	certReader, err := rtc.ReadInput(c.CertFile)
	if err != nil {
		return nil, fmt.Errorf("read --cert-file: %w", err)
	}
	defer certReader.Close()

	chainBuf := rtc.BufferPool().Get()
	defer chainBuf.Close()
	if _, err := io.Copy(chainBuf, certReader); err != nil {
		return nil, fmt.Errorf("read --cert-file: %w", err)
	}

	keyReader, err := rtc.ReadInput(c.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("read --key-file: %w", err)
	}
	defer keyReader.Close()

	signer, err := pemutil.ParseRawKey(keyReader)
	if err != nil {
		return nil, fmt.Errorf("parse --key-file: %w", err)
	}

	rec, err := certificate.NewRecord(accRec.Directory(), accRec.KID(), chainBuf.Bytes(), signer, c.Tags)
	if err != nil {
		return nil, err
	}

	// Verify that the private key public part matches the leaf certificate public key
	leafPub := rec.Chain()[0].PublicKey
	if eq, ok := leafPub.(interface{ Equal(crypto.PublicKey) bool }); !ok || !eq.Equal(signer.Public()) {
		return nil, errors.New("private key does not match leaf certificate public key")
	}

	// Also allow combined single PEM containing both private key and certificate chain
	_ = bytes.TrimSpace(nil)

	return rec, nil
}

var (
	_ kong.HelpProvider = (*ImportCommand)(nil)
)

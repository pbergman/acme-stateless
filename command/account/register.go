package account

import (
	"context"
	"crypto"
	_ "embed"
	"encoding/base64"
	"fmt"
	"os"
	"strings"

	"github.com/alecthomas/kong"
	"github.com/mholt/acmez/v3/acme"
	"github.com/pbergman/acme-stateless/account"
	"github.com/pbergman/acme-stateless/command"
	"github.com/pbergman/acme-stateless/model"
	"github.com/pbergman/acme-stateless/pemutil"
)

//go:embed register.description.txt
var registerDescription string

type RegisterCommand struct {
	DirectoryURL string            `name:"directory" short:"d" default:"https://acme-v02.api.letsencrypt.org/directory" help:"ACME directory URL to register the account with."`
	Email        []string          `short:"e" help:"Contact email address(es) for expiration and security notices (can be repeated)."`
	Algorithm    string            `short:"a" default:"ecdsa-p256" enum:"ecdsa-p256,ecdsa-p384,rsa-2048,rsa-4096" help:"Key algorithm to generate when --key is not specified (${enum})."`
	KeyFile      string            `name:"key" short:"k" type:"path" help:"Optional path to an existing raw private key PEM (or '-' for stdin) instead of generating a new key."`
	AgreeTOS     bool              `name:"agree-tos" required:"" help:"Agree to the ACME CA's Terms of Service."`
	EABKID       string            `name:"eab-kid" and:"eab" help:"External Account Binding Key ID (required by CAs like ZeroSSL)."`
	EABHMAC      string            `name:"eab-hmac" and:"eab" help:"External Account Binding base64url-encoded HMAC key."`
	Tags         map[string]string `short:"t" mapsep:"," help:"Key-value tags to attach to the account (e.g. 'env=prod,ca=letsencrypt')."`
	Dump         bool              `help:"Dry-run: print the portable PEM to stdout without saving to storage."`
}

func (c *RegisterCommand) Help() string {
	return command.RenderDescription(registerDescription)
}

func (c *RegisterCommand) Run(ctx context.Context, rtc *command.RuntimeContext) error {
	var (
		log   = rtc.Logger()
		store model.AccountStore
		err   error
	)

	if !c.Dump {
		if store, err = rtc.AccountStore(); err != nil {
			return err
		}
	}

	signer, err := c.resolveKey(rtc)
	if err != nil {
		return err
	}

	var contacts []string
	for _, email := range c.Email {
		contacts = append(contacts, "mailto:"+email)
	}

	req := acme.Account{
		Contact:              contacts,
		TermsOfServiceAgreed: c.AgreeTOS,
		PrivateKey:           signer,
	}

	client := rtc.Client(c.DirectoryURL)

	if c.EABKID != "" {
		err = req.SetExternalAccountBinding(ctx, client, acme.EAB{
			KeyID:  strings.TrimSpace(c.EABKID),
			MACKey: c.EABHMAC,
		})
		if err != nil {
			return fmt.Errorf("set external account binding: %w", err)
		}
	}

	log.Debug("registering ACME account", "directory", c.DirectoryURL, "contacts", contacts)

	acc, err := client.NewAccount(ctx, req)

	if err != nil {
		return fmt.Errorf("register account at CA: %w", err)
	}
	acc.PrivateKey = signer

	record, err := account.NewRecord(c.DirectoryURL, acc, c.Tags)
	if err != nil {
		return fmt.Errorf("create account record: %w", err)
	}

	if c.Dump {
		return account.MarshalRecord(os.Stdout, record)
	}

	if err := store.Save(ctx, record); err != nil {
		return fmt.Errorf("save registered account: %w", err)
	}

	log.Info("registered ACME account",
		"kid", record.KID(),
		"status", record.Status(),
		"directory", c.DirectoryURL,
	)

	return nil
}

func (c *RegisterCommand) resolveKey(rtc *command.RuntimeContext) (crypto.Signer, error) {
	if c.KeyFile != "" {
		input, err := rtc.ReadInput(c.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("read private key: %w", err)
		}
		defer input.Close()

		signer, err := account.ParseRawKey(input)
		if err != nil {
			return nil, fmt.Errorf("parse private key: %w", err)
		}
		return signer, nil
	}

	signer, err := pemutil.GenerateKey(c.Algorithm)
	if err != nil {
		return nil, fmt.Errorf("generate %s key: %w", c.Algorithm, err)
	}
	return signer, nil
}

func (c *RegisterCommand) decodeEABHMAC(raw string) ([]byte, error) {
	cleaned := strings.TrimSpace(raw)
	cleaned = strings.TrimRight(cleaned, "=")
	cleaned = strings.NewReplacer("+", "-", "/", "_").Replace(cleaned)

	macKey, err := base64.RawURLEncoding.DecodeString(cleaned)
	if err != nil {
		return nil, fmt.Errorf("invalid base64/base64url HMAC key: %w", err)
	}
	return macKey, nil
}

var (
	_ kong.HelpProvider = (*RegisterCommand)(nil)
)

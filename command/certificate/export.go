package certificate

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"os"

	"github.com/alecthomas/kong"
	"github.com/pbergman/acme-stateless/certificate"
	"github.com/pbergman/acme-stateless/command"
)

//go:embed export.description.txt
var exportDescription string

type ExportCommand struct {
	Domains   []string          `arg:"" optional:"" name:"domain" help:"Primary domain name(s) to export."`
	Tags      map[string]string `short:"t" mapsep:"," help:"Select certificate(s) by key-value tags (e.g. 'env=prod,service=web')."`
	Out       string            `short:"o" type:"path" xor:"dest" help:"Write portable certificate PEM bundle to file (created with 0600 permissions) instead of stdout."`
	OutDir    string            `name:"out-dir" type:"path" xor:"dest" help:"Export <out-dir>/<domain>/{fullchain.pem,privkey.pem} for each matching certificate."`
	CertFile  string            `name:"cert-file" type:"path" xor:"dest" help:"Write fullchain.pem to path (requires --key-file and single matching certificate)."`
	KeyFile   string            `name:"key-file" type:"path" help:"Write privkey.pem to path with 0600 permissions (requires --cert-file)."`
	ReloadCmd []string          `name:"reload-cmd" sep:"none" env:"ACME_RELOAD_CMD" help:"Optional shell command(s) to run after exporting files to disk."`
}

func (c *ExportCommand) Validate() error {
	if len(c.Domains) == 0 && len(c.Tags) == 0 && c.OutDir == "" {
		return errors.New("specify <domain>, --tags (-t), or --out-dir to select certificates to export")
	}
	if (c.CertFile != "") != (c.KeyFile != "") {
		return errors.New("--cert-file and --key-file must be specified together")
	}
	return nil
}

func (c *ExportCommand) Help() string {
	return command.RenderDescription(exportDescription)
}

func (c *ExportCommand) Run(ctx context.Context, rtc *command.RuntimeContext) error {
	records, err := rtc.ResolveCertificates(ctx, c.Domains, c.Tags)
	if err != nil {
		return err
	}
	if len(records) == 0 {
		return errors.New("no matching ACME certificates found")
	}

	log := rtc.Logger()

	// Mode 1: Split fullchain.pem + privkey.pem output (--out-dir or --cert-file + --key-file)
	if c.OutDir != "" || c.CertFile != "" {
		if c.CertFile != "" && len(records) > 1 {
			return fmt.Errorf("matched %d certificates; --cert-file and --key-file require a single certificate", len(records))
		}

		for _, rec := range records {
			if err := rtc.WriteCertificateOutputs(rec, c.OutDir, c.CertFile, c.KeyFile); err != nil {
				return err
			}
			log.Info("exported ACME certificate files", "primary", rec.PrimaryDomain())
		}

		return rtc.RunHook(ctx, false, c.ReloadCmd...)
	}

	// Mode 2: Self-contained portable PEM bundle (--out or stdout)
	if len(records) > 1 {
		return fmt.Errorf("matched %d certificates; narrow selection with <domain> or --tags for portable PEM export", len(records))
	}

	rec := records[0]
	buf := rtc.BufferPool().Get()
	defer buf.Close()

	if err := certificate.MarshalRecord(buf, rec); err != nil {
		return fmt.Errorf("marshal portable certificate PEM: %w", err)
	}

	if c.Out != "" {
		if err := rtc.WriteFileAtomic(c.Out, buf.Bytes(), 0600); err != nil {
			return err
		}
		log.Info("exported portable ACME certificate", "primary", rec.PrimaryDomain(), "file", c.Out)
		return rtc.RunHook(ctx, false, c.ReloadCmd...)
	}

	log.Info("exported portable ACME certificate", "primary", rec.PrimaryDomain(), "file", "stdout")
	_, err = buf.WriteTo(os.Stdout)
	return err
}

var (
	_ kong.HelpProvider = (*ExportCommand)(nil)
)

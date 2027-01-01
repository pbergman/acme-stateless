package proxy

import (
	"context"
	"embed"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"os"
	"text/template"

	"github.com/alecthomas/kong"
	"github.com/pbergman/acme-stateless/command"
)

//go:embed template.description.txt
var templateDescription string

//go:embed templates/*.tmpl
var templateFS embed.FS

var proxyTemplates = template.Must(template.ParseFS(templateFS, "templates/*.tmpl"))

type templateData struct {
	KID        string
	Thumbprint string
	Directory  string
}

type TemplateCommand struct {
	Format     string            `arg:"" enum:"caddyfile,caddy-json,nginx,apache" help:"Target proxy format (caddyfile, caddy-json, nginx, apache)."`
	KID        string            `short:"k" xor:"account" help:"Select ACME account by KID."`
	Tags       map[string]string `short:"t" xor:"account" help:"Select ACME account by tags."`
	Thumbprint string            `short:"T" xor:"account" help:"Render directly from a known RFC 7638 JWK thumbprint without accessing storage."`
	Out        string            `short:"o" type:"path" help:"Write rendered configuration to file instead of stdout."`
}

func (c *TemplateCommand) Help() string {
	return command.RenderDescription(templateDescription)
}

func (c *TemplateCommand) Run(ctx context.Context, rtc *command.RuntimeContext) error {
	var data templateData

	if c.Thumbprint != "" {
		data.Thumbprint = c.Thumbprint
	} else {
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

		thumbprint, err := records[0].Thumbprint()
		if err != nil {
			return fmt.Errorf("compute account thumbprint: %w", err)
		}

		data = templateData{
			KID:        records[0].KID(),
			Thumbprint: thumbprint,
			Directory:  records[0].Directory(),
		}
	}

	var out io.Writer = os.Stdout

	if c.Out != "" {

		fd, err := os.OpenFile(c.Out, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)

		if err != nil {
			return fmt.Errorf("open output file %s: %w", c.Out, err)
		}

		defer fd.Close()

		out = fd
	}

	return proxyTemplates.ExecuteTemplate(out, c.Format+".tmpl", data)
}

var (
	_ kong.HelpProvider = (*TemplateCommand)(nil)
)

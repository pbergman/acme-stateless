package proxy

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/alecthomas/kong"
	"github.com/pbergman/acme-stateless/command"
)

//go:embed template.description.txt
var templateDescription string

type TemplateCommand struct {
	Format     string            `arg:"" enum:"caddyfile,caddy-json,nginx,apache" help:"Target reverse proxy configuration format (${enum})."`
	KID        string            `short:"k" help:"Account KID (Location URL) to generate the responder for."`
	Tags       map[string]string `short:"t" mapsep:"," help:"Select ACME account by key-value tags (e.g. 'env=prod,ca=letsencrypt')."`
	Thumbprint string            `name:"thumbprint" help:"Explicit RFC 7638 JWK thumbprint (skips account storage lookup)."`
	Out        string            `short:"o" type:"path" help:"Write snippet to file instead of stdout."`
	ReloadCmd  []string          `name:"reload-cmd" sep:"none" env:"ACME_RELOAD_CMD" help:"Optional shell command(s) to run after writing --out (can be repeated)."`
}

func (c *TemplateCommand) Validate() error {
	if c.Thumbprint == "" && c.KID == "" && len(c.Tags) == 0 {
		return errors.New("specify --kid (-k), --tags (-t), or --thumbprint")
	}
	if c.Thumbprint != "" && (c.KID != "" || len(c.Tags) > 0) {
		return errors.New("cannot combine --thumbprint with --kid or --tags")
	}
	return nil
}

func (c *TemplateCommand) Help() string {
	return command.RenderDescription(templateDescription)
}

func (c *TemplateCommand) Run(ctx context.Context, rtc *command.RuntimeContext) error {
	thumbprint, err := c.resolveThumbprint(ctx, rtc)
	if err != nil {
		return err
	}

	rendered, err := renderProxySnippet(c.Format, thumbprint)
	if err != nil {
		return err
	}

	if c.Out != "" {
		if err := rtc.WriteFileAtomic(c.Out, []byte(rendered), 0644); err != nil {
			return err
		}
		rtc.Logger().Info("wrote stateless HTTP-01 proxy snippet", "format", c.Format, "file", c.Out)
		return rtc.RunHook(ctx, false, c.ReloadCmd...)
	}

	_, err = os.Stdout.WriteString(rendered)
	return err
}

func (c *TemplateCommand) resolveThumbprint(ctx context.Context, rtc *command.RuntimeContext) (string, error) {
	if c.Thumbprint != "" {
		return strings.TrimSpace(c.Thumbprint), nil
	}

	var kids []string
	if c.KID != "" {
		kids = []string{c.KID}
	}

	accounts, err := rtc.ResolveAccounts(ctx, kids, c.Tags)
	if err != nil {
		return "", err
	}
	if len(accounts) == 0 {
		return "", errors.New("no matching ACME accounts found")
	}
	if len(accounts) > 1 {
		return "", fmt.Errorf("matched %d accounts; narrow selection with --kid or --tags", len(accounts))
	}

	return accounts[0].Thumbprint()
}

func renderProxySnippet(format, thumbprint string) (string, error) {
	switch format {
	case "caddyfile":
		return fmt.Sprintf(`handle /.well-known/acme-challenge/* {
	header Content-Type "text/plain; charset=utf-8"
	respond "{http.request.uri.path.file}.%s" 200
}
`, thumbprint), nil

	case "caddy-json":
		route := map[string]any{
			"match": []map[string]any{
				{"path": []string{"/.well-known/acme-challenge/*"}},
			},
			"handle": []map[string]any{
				{
					"handler":     "static_response",
					"status_code": 200,
					"headers": map[string][]string{
						"Content-Type": {"text/plain; charset=utf-8"},
					},
					"body": fmt.Sprintf("{http.request.uri.path.file}.%s", thumbprint),
				},
			},
		}
		data, err := json.MarshalIndent(route, "", "  ")
		if err != nil {
			return "", err
		}
		return string(data) + "\n", nil

	case "nginx":
		return fmt.Sprintf(`location ~ ^/\.well-known/acme-challenge/([-_A-Za-z0-9]+)$ {
    default_type "text/plain; charset=utf-8";
    return 200 "$1.%s";
}
`, thumbprint), nil

	case "apache":
		return fmt.Sprintf(`<LocationMatch "^/\.well-known/acme-challenge/(?<token>[-_A-Za-z0-9]+)$">
    ForceType "text/plain; charset=utf-8"
    Require all granted
    Header always set Content-Type "text/plain; charset=utf-8"
    RewriteEngine On
    RewriteRule ^ - [R=200,L]
    ErrorDocument 200 "%%{env:MATCH_TOKEN}.%s"
</LocationMatch>
`, thumbprint), nil

	default:
		return "", fmt.Errorf("unsupported template format %q", format)
	}
}

var (
	_ kong.HelpProvider = (*TemplateCommand)(nil)
)

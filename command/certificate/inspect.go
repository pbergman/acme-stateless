package certificate

import (
	"bytes"
	"cmp"
	"context"
	"crypto/x509"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"reflect"
	"slices"
	"strings"
	"text/tabwriter"
	"text/template"
	"time"

	"github.com/alecthomas/kong"
	"github.com/pbergman/acme-stateless/certificate"
	"github.com/pbergman/acme-stateless/command"
	"github.com/pbergman/acme-stateless/model"
	"github.com/pbergman/acme-stateless/pemutil"
)

//go:embed inspect.description.txt
var inspectDescription string

type InspectCommand struct {
	File    string            `name:"file" short:"i" type:"path" xor:"source" help:"Inspect a standalone portable certificate PEM or X.509 chain file (or '-' for stdin)."`
	Domains []string          `arg:"" optional:"" name:"domain" xor:"source" help:"Filter stored certificates by primary domain name."`
	Tags    map[string]string `short:"t" mapsep:"," xor:"source" help:"Filter stored certificates by key-value tags (e.g. 'env=prod,service=web')."`
	JSON    bool              `short:"j" xor:"output" help:"Output machine-readable JSON."`
	Format  string            `short:"f" xor:"output" help:"Format output per item using a Go text/template string."`
}

type inspectOutput struct {
	PrimaryDomain string            `json:"primary_domain"`
	Domains       []string          `json:"domains"`
	AccountKID    string            `json:"account_kid,omitempty"`
	Directory     string            `json:"directory,omitempty"`
	SerialNumber  string            `json:"serial_number"`
	Issuer        string            `json:"issuer,omitempty"`
	NotBefore     time.Time         `json:"not_before"`
	NotAfter      time.Time         `json:"not_after"`
	ExpiresIn     string            `json:"expires_in"`
	Tags          map[string]string `json:"tags,omitempty"`
	CreatedAt     time.Time         `json:"created_at,omitempty"`
	UpdatedAt     time.Time         `json:"updated_at,omitempty"`
}

func (c *InspectCommand) Validate() error {
	if c.File != "" && (len(c.Domains) > 0 || len(c.Tags) > 0) {
		return errors.New("cannot combine --file (-i) with <domain> arguments or --tags")
	}
	if c.Format != "" {
		if _, err := template.New("inspect").Funcs(inspectTemplateFuncs).Parse(c.Format); err != nil {
			return fmt.Errorf("invalid --format template: %w", err)
		}
	}
	return nil
}

func (c *InspectCommand) Help() string {
	return command.RenderDescription(inspectDescription)
}

func (c *InspectCommand) Run(ctx context.Context, rtc *command.RuntimeContext) error {
	var (
		items []*inspectOutput
		err   error
	)

	if c.File != "" {
		items, err = c.inspectFile(rtc)
	} else {
		items, err = c.inspectStorage(ctx, rtc)
	}

	if err != nil {
		return err
	}

	return c.render(os.Stdout, items, rtc)
}

func (c *InspectCommand) inspectFile(rtc *command.RuntimeContext) ([]*inspectOutput, error) {
	input, err := rtc.ReadInput(c.File)
	if err != nil {
		return nil, fmt.Errorf("read input: %w", err)
	}
	defer input.Close()

	buf := rtc.BufferPool().Get()
	defer buf.Close()

	if _, err := io.Copy(buf, input); err != nil {
		return nil, fmt.Errorf("read input: %w", err)
	}

	// 1. Try portable certificate bundle (ACME CERTIFICATE META + key + chain)
	if rec, err := certificate.UnmarshalPEM(bytes.NewReader(buf.Bytes())); err == nil && rec != nil {
		return []*inspectOutput{c.toOutput(rec)}, nil
	}

	// 2. Fallback: standard X.509 certificate PEM chain (e.g. fullchain.pem)
	var chain []*x509.Certificate
	for block, err := range pemutil.Scanner(bytes.NewReader(buf.Bytes())) {
		if err != nil {
			return nil, err
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse X.509 certificate: %w", err)
		}
		chain = append(chain, cert)
	}

	if len(chain) == 0 {
		return nil, errors.New("no valid portable certificate record or X.509 CERTIFICATE blocks found")
	}

	leaf := chain[0]
	domains := slices.Clone(leaf.DNSNames)
	if len(domains) == 0 && leaf.Subject.CommonName != "" {
		domains = []string{leaf.Subject.CommonName}
	}

	primary := ""
	if len(domains) > 0 {
		primary = domains[0]
	}

	serial := ""
	if leaf.SerialNumber != nil {
		serial = strings.ToUpper(hex.EncodeToString(leaf.SerialNumber.Bytes()))
	}

	return []*inspectOutput{{
		PrimaryDomain: primary,
		Domains:       domains,
		SerialNumber:  serial,
		Issuer:        leaf.Issuer.CommonName,
		NotBefore:     leaf.NotBefore.UTC(),
		NotAfter:      leaf.NotAfter.UTC(),
		ExpiresIn:     formatRemaining(leaf.NotAfter),
	}}, nil
}

func (c *InspectCommand) inspectStorage(ctx context.Context, rtc *command.RuntimeContext) ([]*inspectOutput, error) {
	records, err := rtc.ResolveCertificates(ctx, c.Domains, c.Tags)
	if err != nil {
		return nil, err
	}

	items := make([]*inspectOutput, len(records))
	for i, rec := range records {
		items[i] = c.toOutput(rec)
	}
	return items, nil
}

func (c *InspectCommand) toOutput(rec model.CertificateRecord) *inspectOutput {
	issuer := ""
	if chain := rec.Chain(); len(chain) > 0 {
		issuer = chain[0].Issuer.CommonName
	}

	return &inspectOutput{
		PrimaryDomain: rec.PrimaryDomain(),
		Domains:       rec.Domains(),
		AccountKID:    rec.AccountKID(),
		Directory:     rec.Directory(),
		SerialNumber:  rec.SerialNumber(),
		Issuer:        issuer,
		NotBefore:     rec.NotBefore(),
		NotAfter:      rec.NotAfter(),
		ExpiresIn:     formatRemaining(rec.NotAfter()),
		Tags:          rec.Tags(),
		CreatedAt:     rec.CreatedAt(),
		UpdatedAt:     rec.UpdatedAt(),
	}
}

func (c *InspectCommand) render(w io.Writer, items []*inspectOutput, rtc *command.RuntimeContext) error {
	if items == nil {
		items = []*inspectOutput{}
	}

	switch {
	case c.JSON:
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(items)

	case c.Format != "":
		buf := rtc.BufferPool().Get()
		defer buf.Close()

		tmpl, err := template.New("output").Funcs(inspectTemplateFuncs).Parse(c.Format)
		if err != nil {
			return err
		}

		for _, item := range items {
			if err := tmpl.Execute(buf, item); err != nil {
				return err
			}
			if x := buf.Len(); x > 0 && buf.Bytes()[x-1] != '\n' {
				_, _ = fmt.Fprintln(buf)
			}
		}

		_, err = buf.WriteTo(w)
		return err

	default:
		buf := rtc.BufferPool().Get()
		defer buf.Close()

		tw := tabwriter.NewWriter(buf, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "DOMAIN\tSANS\tEXPIRES\tACCOUNT KID\tTAGS")
		for _, item := range items {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n",
				cmp.Or(item.PrimaryDomain, "-"),
				cmp.Or(strings.Join(item.Domains, ","), "-"),
				fmt.Sprintf("%s (%s)", item.NotAfter.Format("2006-01-02"), item.ExpiresIn),
				cmp.Or(item.AccountKID, "-"),
				formatCertTags(item.Tags),
			)
		}
		if err := tw.Flush(); err != nil {
			return err
		}

		isTTY := false
		if f, ok := w.(*os.File); ok {
			if info, err := f.Stat(); err == nil {
				isTTY = (info.Mode() & os.ModeCharDevice) != 0
			}
		}

		if isTTY && os.Getenv("NO_COLOR") == "" {
			if header, rest, ok := bytes.Cut(buf.Bytes(), []byte{'\n'}); ok {
				if _, err := fmt.Fprintf(w, "\x1b[1m%s\x1b[0m\n", header); err != nil {
					return err
				}
				_, err := w.Write(rest)
				return err
			}
		}

		_, err := buf.WriteTo(w)
		return err
	}
}

func formatRemaining(notAfter time.Time) string {
	d := time.Until(notAfter)
	if d <= 0 {
		return "expired"
	}
	days := int(d.Hours()) / 24
	if days > 0 {
		return fmt.Sprintf("%dd", days)
	}
	return d.Round(time.Minute).String()
}

func formatCertTags(tags map[string]string) string {
	if len(tags) == 0 {
		return "-"
	}
	keys := slices.Sorted(maps.Keys(tags))
	pairs := make([]string, len(keys))
	for i, k := range keys {
		pairs[i] = k + "=" + tags[k]
	}
	return strings.Join(pairs, ";")
}

var inspectTemplateFuncs = template.FuncMap{
	"default": func(fallback, val any) any {
		if val == nil {
			return fallback
		}
		if z, ok := val.(interface{ IsZero() bool }); ok {
			if z.IsZero() {
				return fallback
			}
			return val
		}
		v := reflect.ValueOf(val)
		switch v.Kind() {
		case reflect.Slice, reflect.Map, reflect.Array:
			if v.Len() == 0 {
				return fallback
			}
		default:
			if v.IsZero() {
				return fallback
			}
		}
		return val
	},
	"format_tags": formatCertTags,
	"join":        strings.Join,
}

var (
	_ kong.HelpProvider = (*InspectCommand)(nil)
)

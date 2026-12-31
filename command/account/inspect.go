package account

import (
	"bytes"
	"cmp"
	"context"
	"crypto"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"reflect"
	"sort"
	"strings"
	"text/tabwriter"
	"text/template"
	"time"

	"github.com/mholt/acmez/v3/acme"
	"github.com/pbergman/acme-stateless/command"
	"github.com/pbergman/acme-stateless/model"
)

//go:embed inspect.description.txt
var inspectDescription string

type InspectCommand struct {
	KeyFile      string            `arg:"" optional:"" type:"path" help:"Path to a portable account PEM or raw private key file (or '-' for stdin)."`
	KID          []string          `short:"k" help:"Filter stored accounts by ACME Account Location URL (can be repeated)."`
	Tags         map[string]string `short:"t" mapsep:"," help:"Filter by key-value tags (e.g. -t 'env=prod,ca=letsencrypt')."`
	JSON         bool              `short:"j" xor:"output" help:"Output machine-readable JSON."`
	Format       string            `short:"f" xor:"output" help:"Format output per item using a Go text/template string."`
	DirectoryURL string            `name:"directory" short:"d" help:"ACME directory URL to query account metadata when inspecting a raw private key."`

	template *template.Template
}

type accountInfo struct {
	KID        string            `json:"kid,omitempty"`
	Directory  string            `json:"directory,omitempty"`
	Status     string            `json:"status,omitempty"`
	Thumbprint string            `json:"thumbprint"`
	Tags       map[string]string `json:"tags,omitempty"`
	CreatedAt  time.Time         `json:"created_at,omitempty"`
	UpdatedAt  time.Time         `json:"updated_at,omitempty"`
}

func (c *InspectCommand) fmtTags(tags map[string]string) string {

	if len(tags) == 0 {
		return "-"
	}

	keys := make([]string, 0, len(tags))

	for k := range tags {
		keys = append(keys, k)
	}

	sort.Strings(keys)

	pairs := make([]string, len(keys))

	for i, k := range keys {
		pairs[i] = k + "=" + tags[k]
	}

	return strings.Join(pairs, ";")
}

func (c *InspectCommand) getTemplate() *template.Template {

	if nil == c.template {
		c.template = template.New("output")
		c.template.Funcs(map[string]any{
			"defaults": func(fallback, val any) any {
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
			"format_tags": c.fmtTags,
		})
	}

	return c.template
}

func (c *InspectCommand) Validate() error {

	if c.KeyFile != "" && (len(c.KID) > 0 || len(c.Tags) > 0) {
		return fmt.Errorf("cannot combine <key-file> argument with --kid or --tags")
	}

	if c.Format != "" {

		tmpl := template.New("output")
		tmpl.Funcs(map[string]any{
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
			"format_tags": c.fmtTags,
		})

		tmpl, err := tmpl.Parse(c.Format)

		if err != nil {
			return fmt.Errorf("invalid --format template: %w", err)
		}

		c.template = tmpl
	}

	return nil
}

func (c *InspectCommand) Help() string {
	return command.RenderDescription(inspectDescription)
}

func (c *InspectCommand) Run(ctx context.Context, rtc *command.RuntimeContext) error {
	var (
		items []*accountInfo
		err   error
	)

	if c.KeyFile != "" {
		items, err = c.inspectFile(ctx, rtc)
	} else {

		if c.DirectoryURL != "" {
			rtc.Logger().Warn("ignoring --directory flag when querying storage")
		}

		items, err = c.inspectStorage(ctx, rtc)
	}

	if err != nil {
		return err
	}

	return c.render(os.Stdout, items, rtc)
}

func (c *InspectCommand) inspectFile(ctx context.Context, rtc *command.RuntimeContext) ([]*accountInfo, error) {

	var (
		err    error
		reader io.Reader
		record model.AccountRecord
		signer crypto.Signer
		closer func() error
	)

	input, err := rtc.ReadInput(c.KeyFile)

	if err != nil {
		return nil, fmt.Errorf("read input: %w", err)
	}

	defer input.Close()

	if record, reader, closer = rtc.TryUnmarshalPEM(input); record == nil {

		record, signer, err = rtc.UnmarshalRawKey(ctx, reader, c.DirectoryURL)

		if nil != closer {
			defer closer()
		}

		if err != nil {
			return nil, fmt.Errorf("create account record: %w", err)
		}

		var (
			acc    *acme.Account
			output = &accountInfo{}
		)

		if record != nil {
			if acc = record.Account(); acc != nil {
				output.KID = acc.Location
				output.Directory = c.DirectoryURL
				output.Status = acc.Status
			}
		}

		if acc == nil && signer != nil {
			acc = &acme.Account{PrivateKey: signer}
		}

		tp, err := acc.Thumbprint()

		if err != nil {
			return nil, fmt.Errorf("compute JWK thumbprint: %w", err)
		}

		output.Thumbprint = tp

		return []*accountInfo{output}, nil
	}

	out, err := c.toAccountInfo(record)

	if err != nil {
		return nil, err
	}

	return []*accountInfo{out}, nil
}

func (c *InspectCommand) inspectStorage(ctx context.Context, rtc *command.RuntimeContext) ([]*accountInfo, error) {

	var (
		items []*accountInfo
	)

	store, err := rtc.AccountStore()

	if err != nil {
		return nil, err
	}

	if len(c.KID) == 0 && len(c.Tags) == 0 {
		for record, err := range store.All(ctx) {

			if err != nil {
				return nil, err
			}

			out, err := c.toAccountInfo(record)

			if err != nil {
				return nil, err
			}

			items = append(items, out)
		}

		return items, nil
	}

	records, err := rtc.ResolveAccounts(ctx, c.KID, c.Tags)

	if err != nil {
		return nil, err
	}

	for _, record := range records {

		out, err := c.toAccountInfo(record)

		if err != nil {
			return nil, err
		}

		items = append(items, out)
	}

	return items, nil
}

func (c *InspectCommand) toAccountInfo(rec model.AccountRecord) (*accountInfo, error) {

	tp, err := rec.Thumbprint()

	if err != nil {
		return nil, err
	}

	return &accountInfo{
		KID:        rec.KID(),
		Directory:  rec.Directory(),
		Status:     rec.Status(),
		Thumbprint: tp,
		Tags:       rec.Tags(),
		CreatedAt:  rec.CreatedAt(),
		UpdatedAt:  rec.UpdatedAt(),
	}, nil
}

func (c *InspectCommand) render(w io.Writer, items []*accountInfo, rtc *command.RuntimeContext) error {

	if items == nil {
		items = []*accountInfo{} // Ensures JSON marshals as [] rather than null
	}

	switch {
	case c.JSON:
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")

		return enc.Encode(items)

	case c.Format != "":

		var buf = rtc.BufferPool().Get()

		defer buf.Close()

		for _, item := range items {

			if err := c.template.Execute(buf, item); err != nil {
				return err
			}

			if x := buf.Len(); x > 0 && buf.Bytes()[x-1] != '\n' {
				_, _ = fmt.Fprintln(buf)
			}
		}

		_, err := buf.WriteTo(w)

		return err

	default:
		buf := rtc.BufferPool().Get()
		defer buf.Close()

		writer := tabwriter.NewWriter(buf, 0, 0, 2, ' ', 0)

		_, _ = fmt.Fprintln(writer, "KID\tSTATUS\tDIRECTORY\tTHUMBPRINT\tTAGS")

		for _, item := range items {
			_, _ = fmt.Fprintf(writer, "%s\t%s\t%s\t%s\t%s\n",
				cmp.Or(item.KID, "-"),
				cmp.Or(item.Status, "-"),
				cmp.Or(item.Directory, "-"),
				cmp.Or(item.Thumbprint, "-"),
				c.fmtTags(item.Tags),
			)
		}

		if err := writer.Flush(); err != nil {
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

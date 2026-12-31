//go:build mysql

package mysql

import (
	"context"
	_ "embed"
	"fmt"
	"io"
	"os"
	"slices"

	"github.com/alecthomas/kong"
	"github.com/pbergman/acme-stateless/command"
)

//go:embed schema.sql
var schemaTemplate string

//go:embed schema.description.txt
var schemaDescription string

type SchemaCommand struct {
	Table string `name:"table" help:"Override target MySQL table name (defaults to DSN ?table= or 'acme_storage')."`
	Drop  bool   `name:"drop" help:"Drop existing table before creating it (prompts for confirmation unless --force)."`
	Force bool   `short:"f" help:"Skip confirmation prompt when --drop is specified."`
	Dump  bool   `name:"dump" help:"Print SQL DDL statements to stdout without connecting to MySQL."`
}

func (c *SchemaCommand) Help() string {
	return command.RenderDescription(schemaDescription)
}

func (c *SchemaCommand) getExecOps() []func(string, io.Writer) error {
	var ops = []func(string, io.Writer) error{
		writeCreateTableSQL,
	}

	if c.Drop {
		ops = slices.Insert(ops, 0, writeDropTableSQL)
	}

	return ops
}

func (c *SchemaCommand) Run(ctx context.Context, rtc *command.RuntimeContext) error {

	var (
		store *Storage
		table string
		err   error
	)

	abstract, err := rtc.Storage()

	if err != nil {
		return err
	}

	if x, ok := abstract.(*Storage); ok {
		store = x
	} else {
		return fmt.Errorf("storage backend %T is not MySQL (pass a mysql:// DSN via --storage)", abstract)
	}

	if c.Table != "" {

		store = &Storage{
			table:  c.Table,
			parent: store,
			db:     store.db,
		}
	}

	table = store.Table()

	if err := validateTableName(&table); err != nil {
		return err
	}

	if c.Dump {

		for _, exec := range c.getExecOps() {
			if err := exec(table, os.Stdout); err != nil {
				return err
			}
		}

		return nil
	}

	if c.Drop && !c.Force {
		ok, err := rtc.Confirm(fmt.Sprintf("DROP and recreate MySQL table %q? All stored accounts and certificates in it will be lost!", table))

		if err != nil {
			return err
		}

		if !ok {
			rtc.Logger().Info("schema drop cancelled", "table", table)
			return nil
		}
	}

	buffer := rtc.BufferPool().Get()

	defer buffer.Close()

	for _, exec := range c.getExecOps() {

		buffer.Reset()

		if err := exec(table, buffer); err != nil {
			return err
		}

		if _, err := store.db.ExecContext(ctx, buffer.String()); err != nil {
			return err
		}
	}

	rtc.Logger().Info("applied MySQL storage schema", "table", table, "dropped", c.Drop)

	return nil
}

var (
	_ kong.HelpProvider = (*SchemaCommand)(nil)
)

//go:build mysql

package main

import (
	"github.com/pbergman/acme-stateless/storage/mysql"
)

func init() {
	app.RegisterStorage("mysql", mysql.Open)
	app.RegisterCommand("storage:mysql:schema", "Create, drop, or dump the MySQL storage table schema.", "storage", &mysql.SchemaCommand{})
}

//go:build !no_file

package main

import (
	"github.com/pbergman/acme-stateless/storage/file"
)

func init() {
	app.RegisterStorage("file", file.Open)
}

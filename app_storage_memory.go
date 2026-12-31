//go:build memory

package main

import (
	"github.com/pbergman/acme-stateless/storage/memory"
)

func init() {
	app.RegisterStorage("memory", memory.Open)
}

package main

import (
	"context"

	"github.com/pbergman/acme-stateless/container"
)

var (
	app = container.NewApp()
)

func main() {
	if err := app.Execute(context.Background()); err != nil {
		app.Logger().Error(err.Error())
	}
}

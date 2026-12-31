package container

import (
	"io"
	"log/slog"
	"os"

	"github.com/pbergman/acme-stateless/model"
	"github.com/pbergman/acme-stateless/mutex"
	"github.com/pbergman/http-client-utils"
	"github.com/pbergman/logger/v4"
)

func (a *App) DebugOutputLevel() clientutils.OutputLevel {
	return clientutils.OutputLevel(a.Verbosity())
}

func (a *App) DebugOutput() io.Writer {

	if a.writer == nil {
		return io.Discard
	}

	return a.writer
}

func (a *App) Logger() *slog.Logger {

	var output = mutex.Read(a, func(a *App) *slog.Logger {
		return a.logger
	})

	if nil != output {
		return output
	}

	var verbosity = a.Verbosity()

	return mutex.Write(a, func(a *App) *slog.Logger {

		var (
			level   slog.Level
			handler slog.Handler = logger.NewWriterHandler(
				&slog.HandlerOptions{
					Level: slog.LevelDebug,
				},
				os.Stderr,
				logger.NewDefaultLineFormatter(),
			)
		)

		switch {
		case verbosity >= model.OutputDebug:
			level = slog.LevelDebug
		case verbosity >= model.OutputVeryVerbose:
			level = slog.LevelInfo
		case verbosity >= model.OutputVerbose:
			level = slog.LevelWarn
		default:
			level = slog.LevelError
		}

		if level > slog.LevelDebug {
			handler = logger.NewThresholdHandler(
				&slog.HandlerOptions{
					Level: slog.LevelError,
				},
				20,
				handler,
			)
		}

		a.logger = logger.New("app", handler)

		return a.logger
	})
}

package container

import (
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/mholt/acmez/v3/acme"
	"github.com/pbergman/acme-stateless/model"
	"github.com/pbergman/acme-stateless/mutex"
	"github.com/pbergman/http-client-utils"
	"github.com/pbergman/logger/v4"
)

func (a *App) GetMaxAttempts() int {
	return 3
}

func (a *App) GetRetryCodes() []int {
	return []int{
		http.StatusTooManyRequests,
		http.StatusBadGateway,
		http.StatusServiceUnavailable,
		http.StatusGatewayTimeout,
	}
}

func (a *App) clientRetry(resp *http.Response) (time.Duration, string, bool) {
	var val = resp.Header.Get("Retry-After")

	if val == "" {
		return 0, "", false
	}

	if secs, err := strconv.Atoi(val); err == nil && secs > 0 {
		return time.Duration(secs) * time.Second, "Retry-After", true
	}

	if t, err := http.ParseTime(val); err == nil {
		if wait := time.Until(t); wait > 0 {
			return wait, "Retry-After", true
		}
	}

	return 0, "", false
}

func (a *App) Client(directory string) *acme.Client {

	var (
		debug     = a.DebugHTTP()
		verbosity = a.Verbosity()
		output    = a.Logger()
	)

	return mutex.Write(a, func(a *App) *acme.Client {

		if nil == a.clients {
			a.clients = make(map[string]*acme.Client)
		}

		if _, ok := a.clients[directory]; !ok {

			var (
				transporter = http.DefaultTransport
			)

			if debug {
				a.writer, transporter = logger.NewSlogWriter(output, slog.LevelDebug), clientutils.NewDebugTransport(transporter, a)
			}

			//  RFC 8555 recommends (section 6.1) a descriptive User-Agent
			transporter = clientutils.NewTransportHandler(
				transporter,
				clientutils.UserAgentModifier[App](""),
			)

			transporter = clientutils.NewRetryTransport(
				transporter,
				a,
				clientutils.NewDebugLogger(
					a,
					clientutils.OutputVerbose,
				),
				a.clientRetry,
			)

			clientutils.SetBufferPool(transporter, a.pool)

			a.clients[directory] = &acme.Client{
				HTTPClient: &http.Client{
					Transport: transporter,
				},
				Directory: directory,
			}

			if false == debug && verbosity >= model.OutputVerbose {
				a.clients[directory].Logger = logger.New("acme", output.Handler())
			}
		}

		return a.clients[directory]
	})

}

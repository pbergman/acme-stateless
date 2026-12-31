package command

import (
	"bufio"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/mholt/acmez/v3"
	"github.com/mholt/acmez/v3/acme"
	"github.com/pbergman/acme-stateless/account"
	"github.com/pbergman/acme-stateless/certificate"
	"github.com/pbergman/acme-stateless/model"
	"github.com/pbergman/acme-stateless/pemutil"
	clientutils "github.com/pbergman/http-client-utils"
	"github.com/pbergman/logger/v4"
)

// statelessSolver satisfies acmez.Solver when an external edge reverse proxy
// (Caddy, Nginx, Apache) answers /.well-known/acme-challenge/<token> in memory.
type statelessSolver struct{}

func (statelessSolver) Present(context.Context, acme.Challenge) error { return nil }
func (statelessSolver) CleanUp(context.Context, acme.Challenge) error { return nil }

type RuntimeContext struct {
	model.AppInterface
}

func (c *RuntimeContext) ReadInput(path string) (*clientutils.Buffer, error) {

	var buf = c.BufferPool().Get()

	if path == "-" {

		if _, err := buf.ReadFrom(os.Stdin); err != nil {
			return nil, err
		}

		return buf, nil
	}

	fd, err := os.Open(path)

	if err != nil {
		return nil, err
	}

	defer fd.Close()

	if _, err := buf.ReadFrom(fd); err != nil {
		return nil, err
	}

	return buf, nil
}

func (c *RuntimeContext) FormatTags(tags map[string]string) string {
	if len(tags) == 0 {
		return "(none)"
	}

	var keys = make([]string, 0, len(tags))
	for k := range tags {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	var pairs = make([]string, 0, len(keys))
	for _, k := range keys {
		var v = tags[k]
		if strings.ContainsAny(v, " \t\n\"") {
			v = strconv.Quote(v)
		}
		pairs = append(pairs, fmt.Sprintf("%s=%s", k, v))
	}
	return strings.Join(pairs, ", ")
}

// Confirm prompts the user on stderr and reads a [y/N] response from stdin.
// Returns an error if stdin is not an interactive terminal.
func (c *RuntimeContext) Confirm(prompt string) (bool, error) {

	info, err := os.Stdin.Stat()

	if err != nil {
		return false, fmt.Errorf("check stdin terminal: %w", err)
	}

	if 0 == (info.Mode() & os.ModeCharDevice) {
		return false, errors.New("confirmation required in non-interactive mode (pass --force / -f to proceed)")
	}

	_, _ = fmt.Fprintf(os.Stderr, "%s [y/N]: ", prompt)

	var line string

	if _, err := fmt.Scanln(&line); err != nil && !errors.Is(err, io.EOF) {

		// Empty line (pressing Enter) triggers "unexpected newline" in fmt.Scanln -> treat as No
		if strings.Contains(err.Error(), "unexpected newline") {
			return false, nil
		}

		return false, fmt.Errorf("read confirmation: %w", err)
	}

	switch strings.ToLower(strings.TrimSpace(line)) {
	case "y", "yes":
		return true, nil
	default:
		return false, nil
	}
}

func (c *RuntimeContext) TryUnmarshalPEM(input io.Reader) (model.AccountRecord, io.Reader, func() error) {

	var (
		buf    = c.BufferPool().Get()
		logger = c.Logger()
	)

	record, err := account.UnmarshalPEM(io.TeeReader(input, buf))

	if err != nil {
		return nil, io.MultiReader(buf, input), buf.Close
	}

	if record != nil {
		logger.Debug("detected portable ACME account PEM", "kid", record.KID())
	}

	_ = buf.Close()

	return record, nil, nil
}

func (c *RuntimeContext) UnmarshalRawKey(ctx context.Context, intput io.Reader, directory string) (model.AccountRecord, crypto.Signer, error) {

	// Otherwise parse as a raw private key and enrich via the ACME CA
	signer, err := account.ParseRawKey(intput)

	if err != nil {
		return nil, nil, fmt.Errorf("parse private key: %w", err)
	}

	if directory == "" {
		return nil, signer, nil
	}

	var (
		client = c.Client(directory)
		logger = c.Logger()
	)

	logger.Debug("querying ACME CA for existing account", "directory", directory)

	acc, err := client.GetAccount(ctx, acme.Account{PrivateKey: signer})

	if err != nil {
		return nil, nil, fmt.Errorf("lookup existing account at CA: %w", err)
	}

	acc.PrivateKey = signer

	if record, err := account.NewRecord(directory, acc, nil); err != nil {
		return nil, signer, err
	} else {
		return record, signer, nil
	}
}

func (c *RuntimeContext) ResolveAccounts(ctx context.Context, kids []string, tags map[string]string) ([]model.AccountRecord, error) {

	if 0 == len(kids) && 0 == len(tags) {
		return nil, nil
	}

	var (
		records []model.AccountRecord
	)

	store, err := c.AccountStore()

	if err != nil {
		return nil, err
	}

	for _, kid := range kids {

		record, err := store.GetByKID(ctx, kid)

		if err != nil {
			return nil, err
		}

		records = append(records, record)
	}

	if len(tags) > 0 {
		for record, err := range store.FindByTags(ctx, tags) {

			if err != nil {
				return nil, err
			}

			records = append(records, record)
		}
	}

	slices.SortFunc(records, func(a, b model.AccountRecord) int {
		return strings.Compare(a.KID(), b.KID())
	})

	records = slices.CompactFunc(records, func(a, b model.AccountRecord) bool {
		return a.KID() == b.KID()
	})

	return records, nil
}

// WriteCertificateOutputs writes fullchain.pem (0644) and privkey.pem (0600) to
// <outDir>/<primary-domain>/ and/or explicit certFile + keyFile paths atomically.
func (c *RuntimeContext) WriteCertificateOutputs(rec model.CertificateRecord, outDir, certFile, keyFile string) error {
	if outDir == "" && certFile == "" && keyFile == "" {
		return nil
	}

	chainBuf := c.BufferPool().Get()
	defer chainBuf.Close()

	keyBuf := c.BufferPool().Get()
	defer keyBuf.Close()

	if err := certificate.MarshalChain(chainBuf, rec.Chain()); err != nil {
		return fmt.Errorf("marshal certificate chain: %w", err)
	}
	if err := pemutil.EncodePrivateKey(keyBuf, rec.PrivateKey()); err != nil {
		return fmt.Errorf("marshal private key: %w", err)
	}

	if outDir != "" {
		dir := filepath.Join(outDir, rec.PrimaryDomain())
		if err := os.MkdirAll(dir, 0755); err != nil {
			return fmt.Errorf("create output directory %s: %w", dir, err)
		}
		if err := c.WriteFileAtomic(filepath.Join(dir, "fullchain.pem"), chainBuf.Bytes(), 0644); err != nil {
			return err
		}
		if err := c.WriteFileAtomic(filepath.Join(dir, "privkey.pem"), keyBuf.Bytes(), 0600); err != nil {
			return err
		}
	}

	if certFile != "" && keyFile != "" {
		if err := c.WriteFileAtomic(certFile, chainBuf.Bytes(), 0644); err != nil {
			return err
		}
		if err := c.WriteFileAtomic(keyFile, keyBuf.Bytes(), 0600); err != nil {
			return err
		}
	}

	return nil
}

// WriteFileAtomic writes data to target via a temporary file in the same directory and renames it into place.
func (c *RuntimeContext) WriteFileAtomic(target string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(target)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return fmt.Errorf("create parent directory for %s: %w", target, err)
	}

	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return fmt.Errorf("create temp file for %s: %w", target, err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp file for %s: %w", target, err)
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod %s: %w", target, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file for %s: %w", target, err)
	}
	if err := os.Rename(tmpName, target); err != nil {
		return fmt.Errorf("rename %s -> %s: %w", tmpName, target, err)
	}
	return nil
}

// RunHook spawns `sh -e` (adding `-x` when verbose > OutputVeryVerbose and `-n` on dryRun)
// and writes hooks directly to its stdin, logging lines on the "cmd" logger channel.
func (c *RuntimeContext) RunHook(ctx context.Context, dryRun bool, hooks ...string) error {

	if len(hooks) == 0 {
		return nil
	}

	var (
		verbose   = c.Verbosity() > model.OutputVeryVerbose || dryRun
		cmdLog    = logger.New("cmd", c.Logger().Handler())
		script    = strings.Join(hooks, "\n") + "\n"
		args      = []string{"-e"}
		scanLines = func(r io.Reader, fn func(string)) {
			s := bufio.NewScanner(r)
			for s.Scan() {
				fn(s.Text())
			}
		}
	)

	if verbose {
		args = append(args, "-x")
	}
	if dryRun {
		args = append(args, "-n")
	}

	cmd := exec.CommandContext(ctx, "sh", args...)
	cmd.Stdin = strings.NewReader(script)

	if verbose {
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			return fmt.Errorf("hook stdout pipe: %w", err)
		}

		stderr, err := cmd.StderrPipe()
		if err != nil {
			return fmt.Errorf("hook stderr pipe: %w", err)
		}

		if err := cmd.Start(); err != nil {
			return fmt.Errorf("start reload hook: %w", err)
		}

		var wg sync.WaitGroup
		wg.Add(2)

		go func() {
			defer wg.Done()
			scanLines(stdout, func(line string) {
				cmdLog.Debug(line)
			})
		}()

		go func() {
			defer wg.Done()
			scanLines(stderr, func(line string) {
				if strings.HasPrefix(line, "+ ") {
					cmdLog.Debug(line)
				} else {
					cmdLog.Error(line)
				}
			})
		}()

		wg.Wait()

		if err := cmd.Wait(); err != nil {
			return fmt.Errorf("reload hook failed: %w", err)
		}

		return nil
	}

	outBuf := c.BufferPool().Get()
	defer outBuf.Close()

	cmd.Stdout = outBuf
	cmd.Stderr = outBuf

	cmdLog.Info("running reload hooks", "count", len(hooks))

	if err := cmd.Run(); err != nil {
		if out := strings.TrimSpace(outBuf.String()); out != "" {
			return fmt.Errorf("reload hook failed: %w\n%s", err, out)
		}
		return fmt.Errorf("reload hook failed: %w", err)
	}

	return nil
}

// IssueCertificate generates a fresh certificate key, submits an ACME order via stateless HTTP-01,
// and returns a populated model.CertificateRecord.
func (c *RuntimeContext) IssueCertificate(ctx context.Context, record model.AccountRecord, domains []string, algorithm string, profile string, tags map[string]string) (model.CertificateRecord, error) {
	certKey, err := pemutil.GenerateKey(algorithm)
	if err != nil {
		return nil, fmt.Errorf("generate %s certificate key: %w", algorithm, err)
	}

	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: domains}, certKey)
	if err != nil {
		return nil, fmt.Errorf("create CSR: %w", err)
	}

	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		return nil, fmt.Errorf("parse CSR: %w", err)
	}

	acc := acme.Account{
		Location:   record.KID(),
		Status:     record.Status(),
		PrivateKey: record.Key(),
	}

	params, err := acmez.OrderParametersFromCSR(acc, csr)
	if err != nil {
		return nil, fmt.Errorf("build ACME order parameters: %w", err)
	}
	if profile != "" {
		params.Profile = profile
	}

	client := &acmez.Client{
		Client: c.Client(record.Directory()),
		ChallengeSolvers: map[string]acmez.Solver{
			acme.ChallengeTypeHTTP01: statelessSolver{},
		},
	}

	c.Logger().Debug("submitting ACME order",
		"primary", domains[0],
		"domains", domains,
		"directory", record.Directory(),
		"kid", record.KID(),
	)

	certs, err := client.ObtainCertificate(ctx, params)
	if err != nil {
		return nil, fmt.Errorf("obtain certificate from CA: %w", err)
	}
	if len(certs) == 0 {
		return nil, errors.New("CA returned zero certificates")
	}

	return certificate.NewRecord(record.Directory(), record.KID(), certs[0].ChainPEM, certKey, tags)
}

// ResolveCertificates loads stored certificates matching domains and/or tags, deduplicated and sorted by PrimaryDomain.
// When both domains and tags are empty, it returns all stored certificates.
func (c *RuntimeContext) ResolveCertificates(ctx context.Context, domains []string, tags map[string]string) ([]model.CertificateRecord, error) {
	store, err := c.CertificateStore()
	if err != nil {
		return nil, err
	}

	var records []model.CertificateRecord

	if len(domains) == 0 && len(tags) == 0 {
		for rec, err := range store.All(ctx) {
			if err != nil {
				return nil, err
			}
			records = append(records, rec)
		}
	} else {
		for _, domain := range domains {
			rec, err := store.GetByDomain(ctx, domain)
			if err != nil {
				return nil, fmt.Errorf("lookup certificate %q: %w", domain, err)
			}
			records = append(records, rec)
		}

		if len(tags) > 0 {
			for rec, err := range store.FindByTags(ctx, tags) {
				if err != nil {
					return nil, err
				}
				records = append(records, rec)
			}
		}
	}

	slices.SortFunc(records, func(a, b model.CertificateRecord) int {
		return strings.Compare(a.PrimaryDomain(), b.PrimaryDomain())
	})
	records = slices.CompactFunc(records, func(a, b model.CertificateRecord) bool {
		return a.PrimaryDomain() == b.PrimaryDomain()
	})

	return records, nil
}

func BinName() string {

	if len(os.Args) > 0 && os.Args[0] != "" {
		return filepath.Base(os.Args[0])
	}

	return "acme-stateless"
}

func RenderDescription(raw string) string {
	return strings.TrimSpace(strings.ReplaceAll(raw, "${bin}", BinName()))
}

func (c *RuntimeContext) DetectKeyAlgorithm(signer crypto.Signer) string {
	switch k := signer.(type) {
	case *ecdsa.PrivateKey:
		if k.Curve == elliptic.P384() {
			return "ecdsa-p384"
		}
		return "ecdsa-p256"
	case *rsa.PrivateKey:
		if k.N != nil && k.N.BitLen() >= 4096 {
			return "rsa-4096"
		}
		return "rsa-2048"
	default:
		return "ecdsa-p256"
	}
}

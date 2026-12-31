package model

//import (
//	"bytes"
//	"errors"
//	"fmt"
//	"io"
//	"os"
//	"os/exec"
//	"path/filepath"
//	"slices"
//	"strconv"
//	"strings"
//)

//type CommandUtils interface {
//}
//
//func ReadInput(path string) (*bytes.Buffer, error) {
//
//	var buf bytes.Buffer
//
//	if path == "-" {
//
//		if _, err := buf.ReadFrom(os.Stdin); err != nil {
//			return nil, err
//		}
//
//		return &buf, nil
//	}
//
//	fd, err := os.Open(path)
//
//	if err != nil {
//		return nil, err
//	}
//
//	defer fd.Close()
//
//	if _, err := buf.ReadFrom(fd); err != nil {
//		return nil, err
//	}
//
//	return &buf, nil
//}
//
//func formatTags(tags map[string]string) string {
//	if len(tags) == 0 {
//		return "(none)"
//	}
//
//	var keys = make([]string, 0, len(tags))
//	for k := range tags {
//		keys = append(keys, k)
//	}
//	slices.Sort(keys)
//
//	var pairs = make([]string, 0, len(keys))
//	for _, k := range keys {
//		var v = tags[k]
//		if strings.ContainsAny(v, " \t\n\"") {
//			v = strconv.Quote(v)
//		}
//		pairs = append(pairs, fmt.Sprintf("%s=%s", k, v))
//	}
//	return strings.Join(pairs, ", ")
//}
//
//func ResolveAccounts(ctx context.Context, store model.AccountStore, kid string, tags map[string]string, single bool) ([]model.AccountRecord, error) {
//	var records []model.AccountRecord
//
//	if kid != "" {
//		var rec, err = store.GetByKID(ctx, kid)
//		if err != nil {
//			return nil, fmt.Errorf("lookup account %q: %w", kid, err)
//		}
//		records = []model.AccountRecord{rec}
//	} else {
//		records = store.FindByTags(tags)
//	}
//
//	if len(records) == 0 {
//		return nil, errors.New("no matching ACME accounts found")
//	}
//	if single && len(records) > 1 {
//		return nil, fmt.Errorf("matched %d accounts; narrow selection with --kid or --tags", len(records))
//	}
//
//	slices.SortFunc(records, func(a, b model.AccountRecord) int {
//		return strings.Compare(a.KID(), b.KID())
//	})
//
//	return records, nil
//}
//
//func openInput(path string) (io.ReadCloser, error) {
//	if path == "-" {
//		return io.NopCloser(os.Stdin), nil
//	}
//	return os.Open(path)
//}
//
//func readInput(path string) ([]byte, error) {
//	rc, err := openInput(path)
//	if err != nil {
//		return nil, err
//	}
//	defer rc.Close()
//
//	return io.ReadAll(rc)
//}
//
//func Confirm(prompt string) (bool, error)
//func RenderDescription(raw string) string

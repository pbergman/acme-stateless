//go:build mysql

package mysql

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"iter"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"
	"github.com/pbergman/acme-stateless/model"
	"github.com/pbergman/acme-stateless/mutex"
)

const DefaultTable = "acme_storage"

type query uint8

const (
	queryStore query = iota
	queryLoad
	queryDelete
	queryAll
)

type Storage struct {
	mutex.Lock
	db        *sql.DB
	parent    *Storage
	table     string
	namespace string
	queries   [4]string
}

func Open(ctx context.Context, dsn string) (model.Storage, error) {

	cfg, err := mysql.ParseDSN(strings.TrimPrefix(dsn, "mysql://"))

	if err != nil {
		return nil, fmt.Errorf("parse mysql DSN: %w", err)
	}

	var table string

	if cfg.Params != nil {
		if t, ok := cfg.Params["table"]; ok {
			table = t
			delete(cfg.Params, "table")
		}
	}

	if err := validateTableName(&table); err != nil {
		return nil, err
	}

	db, err := sql.Open("mysql", cfg.FormatDSN())

	if err != nil {
		return nil, fmt.Errorf("open mysql connection: %w", err)
	}

	db.SetConnMaxLifetime(3 * time.Minute)

	return &Storage{db: db, table: table}, nil

}

func (s *Storage) query(q query) string {

	if int(q) >= len(s.queries) {
		return ""
	}

	value := mutex.Read(s, func(s *Storage) string {
		return s.queries[q]
	})

	if "" != value {
		return value
	}

	return mutex.Write(s, func(s *Storage) string {
		s.queries[queryStore] = fmt.Sprintf("INSERT INTO `%s` (`namespace`, `name`, `data`, `updated_at`) VALUES (?, ?, ?, UTC_TIMESTAMP(6)) ON DUPLICATE KEY UPDATE `data` = VALUES(`data`), `updated_at` = VALUES(`updated_at`)", s.table)
		s.queries[queryLoad] = fmt.Sprintf("SELECT `data` FROM `%s` WHERE `namespace` = ? AND `name` = ?", s.table)
		s.queries[queryDelete] = fmt.Sprintf("DELETE FROM `%s` WHERE `namespace` = ? AND `name` = ?", s.table)
		s.queries[queryAll] = fmt.Sprintf("SELECT `name` FROM `%s` WHERE `namespace` = ? ORDER BY `name` ASC", s.table)

		return s.queries[q]
	})
}

func (s *Storage) Close() error {

	if s.parent == nil && s.db != nil {
		return s.db.Close()
	}

	return nil
}

func (s *Storage) Table() string {
	return s.table
}

func (s *Storage) WithNamespace(ns ...string) model.Storage {

	if len(ns) == 0 {
		return s
	}

	var joined = strings.Join(ns, "/")

	if s.namespace != "" {
		joined = s.namespace + "/" + joined
	}

	return &Storage{
		db:        s.db,
		parent:    s,
		table:     s.table,
		namespace: joined,
	}
}

func (s *Storage) Store(ctx context.Context, name string, r io.Reader) error {

	data, err := io.ReadAll(r)

	if err != nil {
		return fmt.Errorf("read payload for %s: %w", name, err)
	}

	if _, err := s.db.ExecContext(ctx, s.query(queryStore), s.namespace, name, data); err != nil {
		return fmt.Errorf("mysql queryStore %s: %w", name, err)
	}

	return nil
}

func (s *Storage) Load(ctx context.Context, name string) (io.ReadCloser, error) {
	var data []byte

	err := s.db.QueryRowContext(ctx, s.query(queryLoad), s.namespace, name).Scan(&data)

	if errors.Is(err, sql.ErrNoRows) {
		return nil, fs.ErrNotExist
	}

	if err != nil {
		return nil, fmt.Errorf("mysql queryLoad %s: %w", name, err)
	}

	return io.NopCloser(bytes.NewReader(data)), nil
}

func (s *Storage) Delete(ctx context.Context, name string) error {
	res, err := s.db.ExecContext(ctx, s.query(queryDelete), s.namespace, name)

	if err != nil {
		return fmt.Errorf("mysql queryDelete %s: %w", name, err)
	}

	affected, err := res.RowsAffected()

	if err == nil && affected == 0 {
		return fs.ErrNotExist
	}

	return nil
}

func (s *Storage) All(ctx context.Context) iter.Seq2[string, error] {
	return func(yield func(string, error) bool) {
		rows, err := s.db.QueryContext(ctx, s.query(queryAll), s.namespace)

		if err != nil {
			yield("", fmt.Errorf("mysql list records: %w", err))
			return
		}

		defer rows.Close()

		for rows.Next() {
			var name string

			if err := rows.Scan(&name); err != nil {
				yield("", fmt.Errorf("mysql scan record name: %w", err))
				return
			}

			if !yield(name, nil) {
				return
			}
		}

		if err := rows.Err(); err != nil {
			yield("", fmt.Errorf("mysql iterate rows: %w", err))
		}
	}
}

var _ model.Storage = (*Storage)(nil)

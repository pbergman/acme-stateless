package model

import (
	"context"
	"crypto"
	"iter"
	"time"

	"github.com/mholt/acmez/v3/acme"
)

// AccountRecord defines the thread-safe operations on an ACME account record.
type AccountRecord interface {
	Key() crypto.Signer
	Directory() string
	KID() string
	Status() string
	CreatedAt() time.Time
	UpdatedAt() time.Time
	SetStatus(status string)
	RotateKey(key crypto.Signer)
	Account() *acme.Account
	Thumbprint() (string, error)
	Tag(key string) (string, bool)
	Tags() map[string]string
	SetTags(updates map[string]string)
	AddTags(updates map[string]string)
	DeleteTags(keys ...string)
	MatchesTags(selector map[string]string) bool
}

// AccountStore defines the persistence and lookup operations for ACME accounts.
type AccountStore interface {
	All(ctx context.Context) iter.Seq2[AccountRecord, error]
	GetByKID(ctx context.Context, kid string) (AccountRecord, error)
	FindByTags(ctx context.Context, selector map[string]string) iter.Seq2[AccountRecord, error]
	Save(ctx context.Context, record AccountRecord) error
	Delete(ctx context.Context, kid string) error
}

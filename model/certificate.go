package model

import (
	"context"
	"crypto"
	"crypto/x509"
	"iter"
	"time"
)

type CertificateRecord interface {
	PrimaryDomain() string
	Domains() []string
	AccountKID() string
	Directory() string
	SerialNumber() string
	NotBefore() time.Time
	NotAfter() time.Time
	Chain() []*x509.Certificate
	PrivateKey() crypto.Signer
	Tags() map[string]string
	CreatedAt() time.Time
	UpdatedAt() time.Time
}

type CertificateStore interface {
	All(ctx context.Context) iter.Seq2[CertificateRecord, error]
	GetByDomain(ctx context.Context, primaryDomain string) (CertificateRecord, error)
	FindByTags(ctx context.Context, selector map[string]string) iter.Seq2[CertificateRecord, error]
	Save(ctx context.Context, record CertificateRecord) error
	Delete(ctx context.Context, primaryDomain string) error
}

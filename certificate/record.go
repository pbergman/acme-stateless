package certificate

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/pbergman/acme-stateless/model"
	"github.com/pbergman/acme-stateless/mutex"
)

type RecordData struct {
	PrimaryDomain string
	Domains       []string
	AccountKID    string
	Directory     string
	Tags          map[string]string
	CreatedAt     time.Time
	UpdatedAt     time.Time
}

type Record struct {
	mutex.RWLock
	data  *RecordData
	key   crypto.Signer
	chain []*x509.Certificate
}

// NewRecord constructs a validated CertificateRecord from a PEM certificate chain and private key.
func NewRecord(directory, accountKID string, chainPEM []byte, key crypto.Signer, tags map[string]string) (*Record, error) {
	if directory == "" {
		return nil, errors.New("directory URL is required")
	}
	if accountKID == "" {
		return nil, errors.New("account KID is required")
	}
	if key == nil {
		return nil, errors.New("private key is required")
	}

	chain, err := parseCertChainPEM(chainPEM)
	if err != nil {
		return nil, err
	}

	leaf := chain[0]
	domains := slices.Clone(leaf.DNSNames)
	if len(domains) == 0 && leaf.Subject.CommonName != "" {
		domains = []string{leaf.Subject.CommonName}
	}
	if len(domains) == 0 {
		return nil, errors.New("leaf certificate contains no DNS SANs or CommonName")
	}

	now := time.Now().UTC()
	return &Record{
		data: &RecordData{
			PrimaryDomain: domains[0],
			Domains:       domains,
			AccountKID:    accountKID,
			Directory:     directory,
			Tags:          maps.Clone(tags),
			CreatedAt:     now,
			UpdatedAt:     now,
		},
		key:   key,
		chain: chain,
	}, nil
}

func (r *Record) PrimaryDomain() string {
	return mutex.Read(r, func(r *Record) string {
		if r.data == nil {
			return ""
		}
		return r.data.PrimaryDomain
	})
}

func (r *Record) Domains() []string {
	return mutex.Read(r, func(r *Record) []string {
		if r.data == nil {
			return nil
		}
		return slices.Clone(r.data.Domains)
	})
}

func (r *Record) AccountKID() string {
	return mutex.Read(r, func(r *Record) string {
		if r.data == nil {
			return ""
		}
		return r.data.AccountKID
	})
}

func (r *Record) Directory() string {
	return mutex.Read(r, func(r *Record) string {
		if r.data == nil {
			return ""
		}
		return r.data.Directory
	})
}

func (r *Record) SerialNumber() string {
	return mutex.Read(r, func(r *Record) string {
		if len(r.chain) == 0 || r.chain[0].SerialNumber == nil {
			return ""
		}
		return strings.ToUpper(hex.EncodeToString(r.chain[0].SerialNumber.Bytes()))
	})
}

func (r *Record) NotBefore() time.Time {
	return mutex.Read(r, func(r *Record) time.Time {
		if len(r.chain) == 0 {
			return time.Time{}
		}
		return r.chain[0].NotBefore.UTC()
	})
}

func (r *Record) NotAfter() time.Time {
	return mutex.Read(r, func(r *Record) time.Time {
		if len(r.chain) == 0 {
			return time.Time{}
		}
		return r.chain[0].NotAfter.UTC()
	})
}

func (r *Record) Chain() []*x509.Certificate {
	return mutex.Read(r, func(r *Record) []*x509.Certificate {
		return slices.Clone(r.chain)
	})
}

func (r *Record) PrivateKey() crypto.Signer {
	return mutex.Read(r, func(r *Record) crypto.Signer {
		return r.key
	})
}

func (r *Record) Tags() map[string]string {
	return mutex.Read(r, func(r *Record) map[string]string {
		if r.data == nil {
			return nil
		}
		return maps.Clone(r.data.Tags)
	})
}

func (r *Record) CreatedAt() time.Time {
	return mutex.Read(r, func(r *Record) time.Time {
		if r.data == nil {
			return time.Time{}
		}
		return r.data.CreatedAt
	})
}

func (r *Record) UpdatedAt() time.Time {
	return mutex.Read(r, func(r *Record) time.Time {
		if r.data == nil {
			return time.Time{}
		}
		return r.data.UpdatedAt
	})
}

func (r *Record) SetTags(tags map[string]string) {
	mutex.Exec(r, func(r *Record) {
		if r.data == nil {
			r.data = &RecordData{}
		}
		if r.data.Tags == nil {
			r.data.Tags = make(map[string]string, len(tags))
		}
		maps.Copy(r.data.Tags, tags)
		r.data.UpdatedAt = time.Now().UTC()
	})
}

func (r *Record) MatchesTags(selector map[string]string) bool {
	return mutex.Read(r, func(r *Record) bool {
		if r.data == nil {
			return len(selector) == 0
		}
		for k, v := range selector {
			if actual, ok := r.data.Tags[k]; !ok || actual != v {
				return false
			}
		}
		return true
	})
}

type recordSnapshot struct {
	data  RecordData
	key   crypto.Signer
	chain []*x509.Certificate
}

func snapshotRecord(r model.CertificateRecord) recordSnapshot {
	if x, ok := r.(*Record); ok {
		if x == nil {
			return recordSnapshot{}
		}

		return mutex.Read(x, func(x *Record) recordSnapshot {
			snap := recordSnapshot{
				key:   x.key,
				chain: slices.Clone(x.chain),
			}
			if x.data != nil {
				snap.data = *x.data
				snap.data.Domains = slices.Clone(x.data.Domains)
				snap.data.Tags = maps.Clone(x.data.Tags)
			}
			return snap
		})
	}

	return recordSnapshot{
		data: RecordData{
			PrimaryDomain: r.PrimaryDomain(),
			Domains:       r.Domains(),
			AccountKID:    r.AccountKID(),
			Directory:     r.Directory(),
			Tags:          r.Tags(),
			CreatedAt:     r.CreatedAt(),
			UpdatedAt:     r.UpdatedAt(),
		},
		key:   r.PrivateKey(),
		chain: r.Chain(),
	}
}

func parseCertChainPEM(chainPEM []byte) ([]*x509.Certificate, error) {
	var chain []*x509.Certificate
	rest := bytes.TrimSpace(chainPEM)
	for len(rest) > 0 {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse certificate PEM: %w", err)
		}
		chain = append(chain, c)
	}
	if len(chain) == 0 {
		return nil, errors.New("no CERTIFICATE blocks found in PEM")
	}
	return chain, nil
}

var _ model.CertificateRecord = (*Record)(nil)

package account

import (
	"crypto"
	"errors"
	"maps"
	"time"

	"github.com/mholt/acmez/v3/acme"
	"github.com/pbergman/acme-stateless/model"
	"github.com/pbergman/acme-stateless/mutex"
)

// RecordData holds the serializable metadata stored in the ACME ACCOUNT META PEM block.
type RecordData struct {
	Directory string
	KID       string
	Status    string
	Tags      map[string]string
	CreatedAt time.Time
	UpdatedAt time.Time
}

// Record separates concurrency control (mutex.RWLock), metadata (data), and cryptographic
// key material (key) so all goroutines safely observe live state updates.
type Record struct {
	mutex.RWLock

	data *RecordData
	key  crypto.Signer
}

// NewRecord constructs a shared *Record from a CA directory URL, an acme.Account, and tags.
func NewRecord(directory string, account acme.Account, tags map[string]string) (*Record, error) {
	if account.PrivateKey == nil {
		return nil, errors.New("account PrivateKey is required")
	}

	if account.Location == "" {
		return nil, errors.New("account Location (kid) is required")
	}

	var (
		now  = time.Now().UTC()
		data = &RecordData{
			Directory: directory,
			KID:       account.Location,
			Status:    account.Status,
			Tags:      maps.Clone(tags),
			CreatedAt: now,
			UpdatedAt: now,
		}
	)

	return &Record{data: data, key: account.PrivateKey}, nil
}

// Key returns the account's cryptographic private key.
func (r *Record) Key() crypto.Signer {
	return mutex.Read(r, func(r *Record) crypto.Signer { return r.key })
}

// Defer updates UpdatedAt automatically before any write lock releases.
func (r *Record) Defer() {
	r.data.UpdatedAt = time.Now().UTC()
}

// Directory returns the CA Directory URL.
func (r *Record) Directory() string {
	return mutex.Read(r, func(r *Record) string { return r.data.Directory })
}

// KID returns the ACME Key ID (Account Location URL).
func (r *Record) KID() string {
	return mutex.Read(r, func(r *Record) string { return r.data.KID })
}

// Status returns the current account status (e.g. acme.StatusValid).
func (r *Record) Status() string {
	return mutex.Read(r, func(r *Record) string { return r.data.Status })
}

// CreatedAt returns the UTC creation timestamp.
func (r *Record) CreatedAt() time.Time {
	return mutex.Read(r, func(r *Record) time.Time { return r.data.CreatedAt })
}

// UpdatedAt returns the UTC last-modified timestamp.
func (r *Record) UpdatedAt() time.Time {
	return mutex.Read(r, func(r *Record) time.Time { return r.data.UpdatedAt })
}

// SetStatus updates the account status in place so all goroutines observe it immediately.
func (r *Record) SetStatus(status string) {
	mutex.Exec(r, func(r *Record) {
		r.data.Status = status
	})
}

// RotateKey replaces the private key in place after a successful ACME AccountKeyRollover.
func (r *Record) RotateKey(key crypto.Signer) {
	mutex.Exec(r, func(r *Record) {
		r.key = key
	})
}

// Account builds a snapshot *acme.Account ready for acmez / acme client calls.
func (r *Record) Account() *acme.Account {
	return mutex.Read(r, func(r *Record) *acme.Account {
		var account = &acme.Account{
			PrivateKey: r.key,
		}

		if nil != r.data {
			account.Location = r.data.KID
			account.Status = r.data.Status
		}

		return account
	})
}

// Thumbprint computes the base64url-encoded RFC 7638 JWK thumbprint of the
// account's public key using acme.Account.Thumbprint().
func (r *Record) Thumbprint() (string, error) {
	return r.Account().Thumbprint()
}

// Tag returns a single tag value safely.
func (r *Record) Tag(key string) (string, bool) {
	type res struct {
		val string
		ok  bool
	}

	var out = mutex.Read(r, func(r *Record) res {
		var v, ok = r.data.Tags[key]
		return res{v, ok}
	})

	return out.val, out.ok
}

// Tags returns a cloned snapshot of all key-value tags.
func (r *Record) Tags() map[string]string {
	return mutex.Read(r, func(r *Record) map[string]string {
		return maps.Clone(r.data.Tags)
	})
}

// SetTags replaces all tags on the record with a cloned copy of tags.
func (r *Record) SetTags(tags map[string]string) {
	mutex.Exec(r, func(r *Record) {
		r.data.Tags = maps.Clone(tags)
	})
}

// AddTags merges key-value updates into the record's existing tags safely.
func (r *Record) AddTags(updates map[string]string) {
	if len(updates) == 0 {
		return
	}

	mutex.Exec(r, func(r *Record) {
		if r.data.Tags == nil {
			r.data.Tags = make(map[string]string, len(updates))
		}
		maps.Copy(r.data.Tags, updates)
	})
}

// DeleteTags removes specified tag keys safely.
func (r *Record) DeleteTags(keys ...string) {
	mutex.Exec(r, func(r *Record) {
		for _, k := range keys {
			delete(r.data.Tags, k)
		}
	})
}

// MatchesTags reports whether the record contains every key-value pair in selector.
func (r *Record) MatchesTags(selector map[string]string) bool {
	return mutex.Read(r, func(r *Record) bool {
		for k, v := range selector {
			if actual, ok := r.data.Tags[k]; !ok || actual != v {
				return false
			}
		}
		return true
	})
}

var (
	_ model.AccountRecord = (*Record)(nil)
)

package account

import (
	"crypto"
	"errors"
	"fmt"
	"io"
	"maps"

	"github.com/pbergman/acme-stateless/model"
	"github.com/pbergman/acme-stateless/mutex"
	"github.com/pbergman/acme-stateless/pemutil"
)

const pemMetaBlockType = "ACME ACCOUNT META"

// MarshalRecord encodes r into an ACME ACCOUNT META PEM block followed by
// a standard 64-character wrapped PKCS#8 PRIVATE KEY PEM block written to w.
func MarshalRecord(w io.Writer, r model.AccountRecord) error {
	if r == nil {
		return errors.New("record is required")
	}

	var export = snapshotRecord(r)

	if export.key == nil {
		return errors.New("private key is required")
	}

	if export.data.KID == "" {
		return errors.New("KID (account Location) is required")
	}

	if err := pemutil.EncodeGobBlock(w, pemMetaBlockType, &export.data); err != nil {
		return err
	}

	return pemutil.EncodePrivateKey(w, export.key)
}

// UnmarshalPEM decodes a multi-block portable PEM stream into a new shared *Record.
func UnmarshalPEM(r io.Reader) (model.AccountRecord, error) {
	var record = new(Record)

	for block, err := range pemutil.Scanner(r) {
		if err != nil {
			return nil, err
		}

		if block.Type == pemMetaBlockType {
			data, err := pemutil.DecodeGobBlock[RecordData](block)
			if err != nil {
				return nil, err
			}
			record.data = data
			continue
		}

		if signer, ok, err := pemutil.DecodeKeyBlock(block); ok {
			if err != nil {
				return nil, err
			}
			record.key = signer
		}
	}

	var err error

	if record.data == nil {
		err = errors.Join(err, fmt.Errorf("missing %s PEM block", pemMetaBlockType))
	}

	if record.key == nil {
		err = errors.Join(err, errors.New("missing private key PEM block"))
	}

	if err != nil {
		return nil, err
	}

	return record, nil
}

// ParseRawKey decodes a standard raw PEM private key stream (PKCS#8, SEC1 EC, or PKCS#1 RSA).
func ParseRawKey(r io.Reader) (crypto.Signer, error) {
	return pemutil.ParseRawKey(r)
}

type recordSnapshot struct {
	data RecordData
	key  crypto.Signer
}

func snapshotRecord(r model.AccountRecord) recordSnapshot {
	if x, ok := r.(*Record); ok {
		if x == nil {
			return recordSnapshot{}
		}

		return mutex.Read(x, func(x *Record) recordSnapshot {
			var snap = recordSnapshot{
				key: x.key,
			}

			if x.data != nil {
				snap.data = *x.data
				snap.data.Tags = maps.Clone(x.data.Tags)
			}

			return snap
		})
	}

	var snap = recordSnapshot{
		data: RecordData{
			Directory: r.Directory(),
			KID:       r.KID(),
			Status:    r.Status(),
			Tags:      maps.Clone(r.Tags()),
			CreatedAt: r.CreatedAt(),
			UpdatedAt: r.UpdatedAt(),
		},
	}

	if acct := r.Account(); acct != nil {
		snap.key = acct.PrivateKey
	}

	return snap
}

package certificate

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"

	"github.com/pbergman/acme-stateless/model"
	"github.com/pbergman/acme-stateless/pemutil"
)

const pemMetaBlockType = "ACME CERTIFICATE META"

// MarshalRecord encodes r into an ACME CERTIFICATE META PEM block,
// a PKCS#8 PRIVATE KEY block, and CERTIFICATE blocks for the chain.
func MarshalRecord(w io.Writer, r model.CertificateRecord) error {
	if r == nil {
		return errors.New("record is required")
	}

	snap := snapshotRecord(r)
	if snap.data.PrimaryDomain == "" {
		return errors.New("primary domain is required")
	}
	if snap.key == nil {
		return errors.New("private key is required")
	}
	if len(snap.chain) == 0 {
		return errors.New("certificate chain is required")
	}

	if err := pemutil.EncodeGobBlock(w, pemMetaBlockType, &snap.data); err != nil {
		return err
	}
	if err := pemutil.EncodePrivateKey(w, snap.key); err != nil {
		return err
	}
	return MarshalChain(w, snap.chain)
}

// MarshalChain writes each X.509 certificate in chain as a CERTIFICATE PEM block.
func MarshalChain(w io.Writer, chain []*x509.Certificate) error {
	if len(chain) == 0 {
		return errors.New("certificate chain is required")
	}
	for _, c := range chain {
		if err := pem.Encode(w, &pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}); err != nil {
			return fmt.Errorf("encode certificate PEM block: %w", err)
		}
	}
	return nil
}

// UnmarshalPEM decodes a multi-block portable certificate PEM stream into a *Record.
func UnmarshalPEM(r io.Reader) (model.CertificateRecord, error) {
	rec := new(Record)

	for block, err := range pemutil.Scanner(r) {
		if err != nil {
			return nil, err
		}

		switch block.Type {
		case pemMetaBlockType:
			data, err := pemutil.DecodeGobBlock[RecordData](block)
			if err != nil {
				return nil, err
			}
			rec.data = data

		case "CERTIFICATE":
			c, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return nil, fmt.Errorf("parse X.509 certificate: %w", err)
			}
			rec.chain = append(rec.chain, c)

		default:
			if signer, ok, err := pemutil.DecodeKeyBlock(block); ok {
				if err != nil {
					return nil, err
				}
				rec.key = signer
			}
		}
	}

	var err error
	if rec.data == nil {
		err = errors.Join(err, fmt.Errorf("missing %s PEM block", pemMetaBlockType))
	}
	if rec.key == nil {
		err = errors.Join(err, errors.New("missing private key PEM block"))
	}
	if len(rec.chain) == 0 {
		err = errors.Join(err, errors.New("missing CERTIFICATE PEM blocks"))
	}
	if err != nil {
		return nil, err
	}

	return rec, nil
}

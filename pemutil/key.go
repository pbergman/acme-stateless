package pemutil

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
)

// EncodePrivateKey writes key as a PKCS#8 "PRIVATE KEY" PEM block.
func EncodePrivateKey(w io.Writer, key crypto.Signer) error {
	if key == nil {
		return errors.New("private key is required")
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return fmt.Errorf("marshal pkcs8 private key: %w", err)
	}
	if err := pem.Encode(w, &pem.Block{Type: "PRIVATE KEY", Bytes: der}); err != nil {
		return fmt.Errorf("encode private key PEM block: %w", err)
	}
	return nil
}

// DecodeKeyBlock checks if block is a private key PEM block and parses it (PKCS#8, SEC1 EC, or PKCS#1 RSA).
func DecodeKeyBlock(block *pem.Block) (crypto.Signer, bool, error) {
	switch block.Type {
	case "PRIVATE KEY", "EC PRIVATE KEY", "RSA PRIVATE KEY":
		signer, err := ParseAnyPrivateKey(block.Bytes)
		return signer, true, err
	default:
		return nil, false, nil
	}
}

// ParseAnyPrivateKey decodes DER private key bytes in PKCS#8, SEC1 EC, or PKCS#1 RSA format.
func ParseAnyPrivateKey(der []byte) (crypto.Signer, error) {
	if key, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		if signer, ok := key.(crypto.Signer); ok {
			return signer, nil
		}
		return nil, errors.New("PKCS#8 key does not implement crypto.Signer")
	}
	if key, err := x509.ParseECPrivateKey(der); err == nil {
		return key, nil
	}
	if key, err := x509.ParsePKCS1PrivateKey(der); err == nil {
		return key, nil
	}
	return nil, errors.New("unsupported private key format (expected PKCS#8, EC, or RSA)")
}

// ParseRawKey reads the first private key PEM block from r.
func ParseRawKey(r io.Reader) (crypto.Signer, error) {
	for block, err := range Scanner(r) {
		if err != nil {
			return nil, err
		}
		if key, ok, err := DecodeKeyBlock(block); ok {
			return key, err
		}
	}
	return nil, errors.New("missing private key PEM block")
}

// GenerateKey generates a new private key for the given algorithm identifier
// ("ecdsa-p256", "ecdsa-p384", "rsa-2048", or "rsa-4096").
func GenerateKey(algorithm string) (crypto.Signer, error) {
	switch algorithm {
	case "ecdsa-p256":
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "ecdsa-p384":
		return ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case "rsa-2048":
		return rsa.GenerateKey(rand.Reader, 2048)
	case "rsa-4096":
		return rsa.GenerateKey(rand.Reader, 4096)
	default:
		return nil, fmt.Errorf("unsupported key algorithm %q", algorithm)
	}
}

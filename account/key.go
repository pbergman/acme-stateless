package account

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"strings"
)

// GenerateKeyWithAlgorithm generates a private key for the requested algorithm
// ("ecdsa-p256", "ecdsa-p384", "rsa-2048", or "rsa-4096").
func GenerateKeyWithAlgorithm(alg string) (crypto.Signer, error) {
	switch strings.ToLower(strings.TrimSpace(alg)) {
	case "", "ecdsa-p256":
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "ecdsa-p384":
		return ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case "rsa-2048":
		return rsa.GenerateKey(rand.Reader, 2048)
	case "rsa-4096":
		return rsa.GenerateKey(rand.Reader, 4096)
	default:
		return nil, fmt.Errorf("unsupported key algorithm %q (expected ecdsa-p256, ecdsa-p384, rsa-2048, or rsa-4096)", alg)
	}
}

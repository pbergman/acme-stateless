package account

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"testing"
)

func TestGenerateKeyWithAlgorithm(t *testing.T) {
	tests := []struct {
		name  string
		alg   string
		check func(t *testing.T, key any)
	}{
		{
			name: "default empty string uses ecdsa-p256",
			alg:  "",
			check: func(t *testing.T, key any) {
				ec, ok := key.(*ecdsa.PrivateKey)
				if !ok {
					t.Fatalf("expected *ecdsa.PrivateKey, got %T", key)
				}
				if ec.Curve != elliptic.P256() {
					t.Fatalf("expected P-256 curve, got %v", ec.Curve.Params().Name)
				}
			},
		},
		{
			name: "ecdsa-p256 explicit with whitespace and uppercase",
			alg:  "  ECDSA-P256  ",
			check: func(t *testing.T, key any) {
				ec, ok := key.(*ecdsa.PrivateKey)
				if !ok {
					t.Fatalf("expected *ecdsa.PrivateKey, got %T", key)
				}
				if ec.Curve != elliptic.P256() {
					t.Fatalf("expected P-256 curve, got %v", ec.Curve.Params().Name)
				}
			},
		},
		{
			name: "ecdsa-p384",
			alg:  "ecdsa-p384",
			check: func(t *testing.T, key any) {
				ec, ok := key.(*ecdsa.PrivateKey)
				if !ok {
					t.Fatalf("expected *ecdsa.PrivateKey, got %T", key)
				}
				if ec.Curve != elliptic.P384() {
					t.Fatalf("expected P-384 curve, got %v", ec.Curve.Params().Name)
				}
			},
		},
		{
			name: "rsa-2048",
			alg:  "rsa-2048",
			check: func(t *testing.T, key any) {
				rk, ok := key.(*rsa.PrivateKey)
				if !ok {
					t.Fatalf("expected *rsa.PrivateKey, got %T", key)
				}
				if bits := rk.N.BitLen(); bits != 2048 {
					t.Fatalf("expected 2048-bit RSA key, got %d", bits)
				}
			},
		},
		{
			name: "rsa-4096",
			alg:  "rsa-4096",
			check: func(t *testing.T, key any) {
				rk, ok := key.(*rsa.PrivateKey)
				if !ok {
					t.Fatalf("expected *rsa.PrivateKey, got %T", key)
				}
				if bits := rk.N.BitLen(); bits != 4096 {
					t.Fatalf("expected 4096-bit RSA key, got %d", bits)
				}
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			signer, err := GenerateKeyWithAlgorithm(tc.alg)
			if err != nil {
				t.Fatalf("GenerateKeyWithAlgorithm(%q) unexpected error: %v", tc.alg, err)
			}
			if signer == nil {
				t.Fatal("expected non-nil crypto.Signer")
			}
			tc.check(t, signer)
		})
	}
}

func TestGenerateKeyWithAlgorithm_Unsupported(t *testing.T) {
	for _, alg := range []string{"ed25519", "rsa-1024", "ecdsa-p521", "unknown"} {
		if _, err := GenerateKeyWithAlgorithm(alg); err == nil {
			t.Fatalf("expected error for unsupported algorithm %q, got nil", alg)
		}
	}
}

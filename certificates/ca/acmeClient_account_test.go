package ca

import (
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

func TestNewACMEAccountKeySelection(t *testing.T) {
	key, err := newACMEAccountKey(jose.ES256)
	if err != nil || key == nil || key.Algorithm != jose.ES256 || !key.Valid() {
		t.Fatalf("default account algorithm failed: %v", err)
	}
	if _, err := newACMEAccountKey(""); err == nil {
		t.Fatal("empty account algorithm accepted")
	}
	if _, err := newACMEAccountKey(jose.HS256); err == nil {
		t.Fatal("symmetric account algorithm accepted")
	}
	if !mldsa.Supported {
		for _, algorithm := range []string{jose.MLDSA44, jose.MLDSA65, jose.MLDSA87} {
			if _, err := newACMEAccountKey(algorithm); err == nil {
				t.Fatalf("%s accepted without ML-DSA toolchain", algorithm)
			}
		}
	}
}

func TestSuppliedACMEAccountPrivateKey(t *testing.T) {
	private, err := newACMEAccountKey(jose.ES256)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateACMEAccountPrivateKey(private); err != nil {
		t.Fatalf("valid private key was refused: %v", err)
	}
	public := private.Public()
	if err := validateACMEAccountPrivateKey(&public); err == nil {
		t.Fatal("public key was accepted as account signing key")
	}
	if _, err := NewACMEClientWithAccountKey("https://ca.example.test/acme/directory", nil, &public); err == nil {
		t.Fatal("public key reached account registration")
	}
	unsupported := *private
	unsupported.Algorithm = jose.HS256
	if err := validateACMEAccountPrivateKey(&unsupported); err == nil {
		t.Fatal("unsupported account algorithm was accepted")
	}
}

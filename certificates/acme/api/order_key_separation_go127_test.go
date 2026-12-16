//go:build go1.27

package api

import (
	"crypto/x509"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
)

func TestValidateMLDSAAccountKeySeparation(t *testing.T) {
	for _, algorithm := range []string{jose.MLDSA44, jose.MLDSA65, jose.MLDSA87} {
		t.Run(algorithm, func(t *testing.T) {
			accountKey, err := jose.GenerateJWK(jose.AKP, algorithm, algorithm, "sig", "", 0)
			if err != nil {
				t.Fatal(err)
			}
			leafKey, err := jose.GenerateJWK(jose.AKP, algorithm, algorithm, "sig", "", 0)
			if err != nil {
				t.Fatal(err)
			}
			accountPublic := accountKey.Public()
			leafPublic := leafKey.Public()
			account := &acme.Account{Key: &accountPublic}
			if err := validateAccountKeySeparation(account, &x509.CertificateRequest{PublicKey: leafPublic.Key}); err != nil {
				t.Fatalf("distinct ML-DSA keys rejected: %v", err)
			}
			if err := validateAccountKeySeparation(account, &x509.CertificateRequest{PublicKey: accountPublic.Key}); err == nil {
				t.Fatal("reused ML-DSA account key accepted")
			}
		})
	}
}

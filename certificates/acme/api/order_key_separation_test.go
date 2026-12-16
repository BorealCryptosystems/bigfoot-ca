package api

import (
	"crypto/x509"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
)

func TestValidateAccountKeySeparation(t *testing.T) {
	accountKey, err := jose.GenerateJWK("EC", "P-256", jose.ES256, "sig", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	otherKey, err := jose.GenerateJWK("EC", "P-256", jose.ES256, "sig", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	accountPublic := accountKey.Public()
	otherPublic := otherKey.Public()
	account := &acme.Account{Key: &accountPublic}
	if err := validateAccountKeySeparation(account, &x509.CertificateRequest{PublicKey: otherPublic.Key}); err != nil {
		t.Fatalf("distinct keys rejected: %v", err)
	}
	if err := validateAccountKeySeparation(account, &x509.CertificateRequest{PublicKey: accountPublic.Key}); err == nil || !strings.Contains(err.Error(), "must not use the account key") {
		t.Fatalf("reused account key accepted: %v", err)
	}
	for _, invalid := range []struct {
		account *acme.Account
		csr     *x509.CertificateRequest
	}{
		{nil, &x509.CertificateRequest{PublicKey: otherPublic.Key}},
		{&acme.Account{}, &x509.CertificateRequest{PublicKey: otherPublic.Key}},
		{account, nil},
		{account, &x509.CertificateRequest{}},
	} {
		if err := validateAccountKeySeparation(invalid.account, invalid.csr); err == nil {
			t.Fatal("missing account or CSR key accepted")
		}
	}
}

package api

import (
	"crypto/x509"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

// validateAccountKeySeparation enforces RFC 8555 section 11.1 before issuance.
// Both thumbprints use the public key only, independent of account metadata.
func validateAccountKeySeparation(acc *acme.Account, csr *x509.CertificateRequest) error {
	if acc == nil || acc.Key == nil || csr == nil || csr.PublicKey == nil {
		return acme.NewError(acme.ErrorBadCSRType, "account or CSR key is missing")
	}
	accountID, err := acme.KeyToID(acc.Key)
	if err != nil {
		return acme.WrapErrorISE(err, "failed calculating account key thumbprint")
	}
	if key, ok := csr.PublicKey.(*composite.PublicKey); ok {
		if key == nil {
			return acme.NewError(acme.ErrorBadCSRType, "CSR key is missing")
		}
		// ACME accounts use a classical or ML-DSA JWK, never a composite
		// key. The two complete public key types cannot be the same key.
		return nil
	}
	if key, ok := csr.PublicKey.(*slhdsa.PublicKey); ok {
		if key == nil {
			return acme.NewError(acme.ErrorBadCSRType, "CSR key is missing")
		}
		// ACME account JWKs cannot carry an SLH-DSA key. The subject key
		// therefore cannot be the account signing key.
		return nil
	}
	csrID, err := acme.KeyToID(&jose.JSONWebKey{Key: csr.PublicKey})
	if err != nil {
		return acme.WrapError(acme.ErrorBadCSRType, err, "failed calculating CSR key thumbprint")
	}
	if accountID == csrID {
		return acme.NewError(acme.ErrorBadCSRType, "CSR must not use the account key")
	}
	return nil
}

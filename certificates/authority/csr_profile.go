package authority

import (
	"crypto/x509"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

// validateCSRProfile checks the subject key and proof-of-possession algorithm
// against the CA's explicit ML-DSA parameter set. Signature verification is
// performed by the caller before this check.
func validateCSRProfile(profile string, csr *x509.CertificateRequest) error {
	if csr == nil {
		return errors.New("certificate request is absent")
	}
	if profile == "" || profile == "classic" {
		return nil
	}
	if !capability.IsMLDSA(profile) {
		return &capability.Error{
			Code: capability.UnknownProfileCode, Reason: "unknown X.509 profile",
		}
	}
	if !mldsa.Supported {
		return capability.ToolchainUnavailable()
	}
	publicKey, ok := csr.PublicKey.(*mldsa.PublicKey)
	if !ok || publicKey == nil ||
		publicKey.Parameters().String() != profile ||
		csr.SignatureAlgorithm.String() != profile {
		return &capability.Error{
			Code:   capability.InvalidProfileCode,
			Reason: "certificate request does not match X.509 profile",
		}
	}
	return nil
}

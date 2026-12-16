package authority

import (
	"crypto"
	"crypto/x509"
	"errors"

	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/keyutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

// validateTLSCertificateProfile checks the direct CAS response used for the
// server identity. This path does not pass through signX509.
func (a *Authority) validateTLSCertificateProfile(profile string,
	response *casapi.CreateCertificateResponse, signer crypto.Signer) error {
	if !capability.IsMLDSA(profile) {
		return nil
	}
	if response == nil || response.Certificate == nil || signer == nil {
		return errors.New("TLS certificate response is incomplete")
	}
	cert := response.Certificate
	publicKey, ok := cert.PublicKey.(*mldsa.PublicKey)
	if !ok || publicKey == nil || publicKey.Parameters().String() != profile ||
		cert.SignatureAlgorithm.String() != profile {
		return errors.New("TLS certificate does not match X.509 profile")
	}
	if keyutil.VerifyPair(cert.PublicKey, signer) != nil {
		return errors.New("TLS certificate key does not match generated key")
	}
	if len(a.intermediateX509Certs) == 0 || a.intermediateX509Certs[0] == nil {
		return errors.New("TLS certificate issuer is absent")
	}
	issuer := a.intermediateX509Certs[0]
	if err := validateIssuerCertificateProfile(profile, issuer); err != nil {
		return err
	}
	if err := cert.CheckSignatureFrom(issuer); err != nil {
		return errors.New("TLS certificate signature is invalid")
	}
	if cert.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return errors.New("TLS certificate cannot sign handshakes")
	}
	return nil
}

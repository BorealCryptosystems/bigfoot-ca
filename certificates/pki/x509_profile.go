package pki

import (
	"crypto/x509"
	"errors"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/keyutil"
	kmsapi "github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/softkms"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

// caSignatureAlgorithm validates an explicit CA profile before any key is
// created. The software CA is the only ML-DSA key provider qualified here.
func (p *PKI) caSignatureAlgorithm() (kmsapi.SignatureAlgorithm, error) {
	profile := p.options.x509Profile
	if profile == "" || profile == "classic" {
		return kmsapi.UnspecifiedSignAlgorithm, nil
	}

	var algorithm kmsapi.SignatureAlgorithm
	switch profile {
	case "ML-DSA-44":
		algorithm = kmsapi.MLDSA44
	case "ML-DSA-65":
		algorithm = kmsapi.MLDSA65
	case "ML-DSA-87":
		algorithm = kmsapi.MLDSA87
	default:
		return 0, &capability.Error{
			Code: capability.UnknownProfileCode, Reason: "unknown X.509 profile",
		}
	}

	if err := capability.CheckKeyGeneration(profile, "softkms"); err != nil {
		return 0, err
	}
	if !p.casOptions.Is(apiv1.SoftCAS) {
		return 0, &capability.Error{
			Code: capability.ProviderUnknownCode, Reason: capability.KeyProviderReason,
		}
	}
	if p.casOptions.KeyManager != nil {
		manager, ok := p.casOptions.KeyManager.(*softkms.SoftKMS)
		if !ok || manager == nil {
			return 0, &capability.Error{
				Code: capability.ProviderUnknownCode, Reason: capability.KeyProviderReason,
			}
		}
	}
	if p.Kms != nil && !strings.EqualFold(p.Kms.Type.String(), "softkms") {
		return 0, &capability.Error{
			Code: capability.ProviderUnknownCode, Reason: capability.KeyProviderReason,
		}
	}
	return algorithm, nil
}

func validateMLDSACAResponse(profile string, response *apiv1.CreateCertificateAuthorityResponse, parent *x509.Certificate) error {
	if response == nil || response.Certificate == nil || response.Signer == nil {
		return errors.New("ML-DSA CA certificate or signer is absent")
	}
	cert := response.Certificate
	publicKey, ok := cert.PublicKey.(*mldsa.PublicKey)
	if !ok || publicKey == nil || publicKey.Parameters().String() != profile ||
		cert.SignatureAlgorithm.String() != profile {
		return errors.New("ML-DSA CA certificate parameter set does not match profile")
	}
	if !cert.IsCA || cert.KeyUsage&x509.KeyUsageCertSign == 0 ||
		cert.KeyUsage&x509.KeyUsageCRLSign == 0 {
		return errors.New("ML-DSA CA constraints or key usages are invalid")
	}
	if !keyutil.Equal(cert.PublicKey, response.PublicKey) ||
		keyutil.VerifyPair(cert.PublicKey, response.Signer) != nil {
		return errors.New("ML-DSA CA signer does not match certificate")
	}
	if parent == nil {
		parent = cert
	}
	if err := cert.CheckSignatureFrom(parent); err != nil {
		return errors.New("ML-DSA CA certificate signature is invalid")
	}
	return nil
}

package pki

import (
	"crypto/x509"
	"errors"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/keyutil"
	kmsapi "github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/pkcs11"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/softkms"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

// caSignatureAlgorithm validates an explicit CA profile before any key is
// created. A PKCS #11 request must name a token-backed key for both issuers.
func (p *PKI) caSignatureAlgorithm() (kmsapi.SignatureAlgorithm, error) {
	profile := p.options.x509Profile
	if profile == "" || profile == "classic" {
		manager, pkcs11Manager := p.casOptions.KeyManager.(*pkcs11.PKCS11)
		configuredPKCS11 := p.Kms != nil && strings.EqualFold(p.Kms.Type.String(), "pkcs11")
		if p.options.kmsURI != "" || pkcs11Manager || configuredPKCS11 {
			if !p.casOptions.Is(apiv1.SoftCAS) || !pkcs11Manager || manager == nil {
				return 0, errors.New("PKCS #11 KMS URI requires a PKCS #11 key manager")
			}
			if p.Kms != nil && !strings.EqualFold(p.Kms.Type.String(), "pkcs11") {
				return 0, errors.New("PKCS #11 KMS URI conflicts with key manager type")
			}
			if err := p.validatePKCS11CAKeys(); err != nil {
				return 0, err
			}
		}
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

	if !p.casOptions.Is(apiv1.SoftCAS) {
		return 0, &capability.Error{
			Code: capability.ProviderUnknownCode, Reason: capability.KeyProviderReason,
		}
	}
	provider := "softkms"
	if p.casOptions.KeyManager != nil {
		switch manager := p.casOptions.KeyManager.(type) {
		case *softkms.SoftKMS:
			if manager == nil {
				return 0, &capability.Error{
					Code: capability.ProviderUnknownCode, Reason: capability.KeyProviderReason,
				}
			}
		case *pkcs11.PKCS11:
			if manager == nil {
				return 0, &capability.Error{
					Code: capability.ProviderUnknownCode, Reason: capability.KeyProviderReason,
				}
			}
			provider = "pkcs11"
		default:
			return 0, &capability.Error{
				Code: capability.ProviderUnknownCode, Reason: capability.KeyProviderReason,
			}
		}
	}
	if p.options.kmsURI != "" && provider != "pkcs11" {
		return 0, errors.New("PKCS #11 KMS URI requires a PKCS #11 key manager")
	}
	if p.Kms != nil && !strings.EqualFold(p.Kms.Type.String(), provider) {
		return 0, &capability.Error{
			Code: capability.ProviderUnknownCode, Reason: capability.KeyProviderReason,
		}
	}
	if err := capability.CheckKeyGeneration(profile, provider); err != nil {
		return 0, err
	}
	if provider == "pkcs11" &&
		(!strings.HasPrefix(p.options.rootKeyURI, "pkcs11:") ||
			!strings.HasPrefix(p.options.intermediateKeyURI, "pkcs11:")) {
		return 0, errors.New("PKCS#11 root and intermediate key URIs are required")
	}
	if provider == "pkcs11" {
		if err := p.validatePKCS11CAKeys(); err != nil {
			return 0, err
		}
	}
	return algorithm, nil
}

func (p *PKI) validatePKCS11CAKeys() error {
	if p.options.kmsURI == "" {
		return errors.New("PKCS #11 CA requires a pinned KMS URI for reopening")
	}
	if err := validatePKCS11KMSURI(p.options.kmsURI); err != nil {
		return err
	}
	if p.options.rootKeyURI == p.options.intermediateKeyURI {
		return errors.New("PKCS #11 root and intermediate require distinct key URIs")
	}
	if err := ValidatePKCS11KeyURI(p.options.rootKeyURI); err != nil {
		return err
	}
	return ValidatePKCS11KeyURI(p.options.intermediateKeyURI)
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

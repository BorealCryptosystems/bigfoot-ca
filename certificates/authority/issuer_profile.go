package authority

import (
	"crypto"
	"crypto/x509"
	"errors"
	"strings"

	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms"
	kmsapi "github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/pkcs11"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

// loadIssuerSigner checks the issuer certificate before loading its key. An
// ML-DSA signer is loaded through a key manager binding that checks the
// configured issuer certificate and a challenge signature.
func (a *Authority) loadIssuerSigner(cert *x509.Certificate) (crypto.Signer, error) {
	profile := ""
	if a.config.AuthorityConfig != nil {
		profile = a.config.AuthorityConfig.X509Profile
	}
	if err := validateIssuerCertificateProfile(profile, cert); err != nil {
		return nil, err
	}
	request := &kmsapi.CreateSignerRequest{
		SigningKey: a.config.IntermediateKey,
		Password:   a.password,
	}
	manager := a.keyManager
	_, isMLDSA := cert.PublicKey.(*mldsa.PublicKey)
	if isMLDSA {
		if _, err := configuredTokenIssuerManager(a.config.KMS, manager); err != nil {
			return nil, err
		}
	}
	wrapped := false
	if isMLDSA {
		manager, wrapped = issuerUnderlyingManager(manager)
	}
	signer, err := kms.CreateSignerForPublicKey(manager, request, cert.PublicKey)
	if err != nil {
		return nil, err
	}
	if wrapped {
		return &instrumentedKMSSigner{Signer: signer, meter: a.meter}, nil
	}
	return signer, nil
}

// validateIssuerServiceOption prevents an injected CA service from bypassing
// the local issuer key binding required by an explicit ML-DSA profile.
func (a *Authority) validateIssuerServiceOption() error {
	if err := a.validateManagedIssuerCAS(); err != nil {
		return err
	}
	profile := ""
	if a.config.AuthorityConfig != nil {
		profile = a.config.AuthorityConfig.X509Profile
	}
	if (capability.IsMLDSA(profile) || capability.IsComposite(profile) ||
		capability.IsSLH(profile)) && a.x509CAService != nil {
		return &capability.Error{
			Code: capability.ProviderUnknownCode, Reason: capability.KeyProviderReason,
		}
	}
	if profile == "" || profile == "classic" {
		for _, cert := range a.intermediateX509Certs {
			if cert != nil {
				if _, ok := cert.PublicKey.(*mldsa.PublicKey); ok {
					return &capability.Error{
						Code:   capability.InvalidProfileCode,
						Reason: "issuer key requires an explicit ML-DSA profile",
					}
				}
			}
		}
	}
	return nil
}

// validateEffectiveCASProfile checks the selected service after linked CA
// configuration has been applied, before the service is created.
func validateEffectiveCASProfile(profile string, options casapi.Options) error {
	if (!capability.IsMLDSA(profile) && !capability.IsComposite(profile) &&
		!capability.IsSLH(profile)) || options.Is(casapi.SoftCAS) {
		return nil
	}
	return &capability.Error{
		Code: capability.ProviderUnknownCode, Reason: capability.KeyProviderReason,
	}
}

// issuerUnderlyingManager opens only the instrumentation wrappers created by
// this package. It does not trust a provider-supplied unwrapping interface.
func issuerUnderlyingManager(manager kms.KeyManager) (kms.KeyManager, bool) {
	switch wrapped := manager.(type) {
	case *instrumentedKeyAndDecrypterManager:
		if wrapped == nil {
			return nil, false
		}
		inner, ok := wrapped.KeyManager.(*instrumentedKeyManager)
		if !ok || inner == nil {
			return manager, false
		}
		return inner.KeyManager, true
	case *instrumentedKeyManager:
		if wrapped == nil {
			return nil, false
		}
		return wrapped.KeyManager, true
	default:
		return manager, false
	}
}

// configuredTokenIssuerManager binds a PQ issuer's configured provider to the
// manager that will perform signing. Only this package's instrumentation
// wrappers may be unwrapped; an injected provider cannot claim token status.
func configuredTokenIssuerManager(options *kmsapi.Options, manager kms.KeyManager) (bool, error) {
	configuredToken := false
	if options != nil {
		kmsType, err := options.GetType()
		if err != nil {
			return false, errors.New("issuer KMS type is invalid")
		}
		configuredToken = strings.EqualFold(string(kmsType), string(kmsapi.PKCS11))
		if options.URI != "" {
			uriType, err := kmsapi.TypeOf(options.URI)
			if err != nil {
				return false, errors.New("issuer KMS URI is invalid")
			}
			if (uriType == kmsapi.PKCS11) != configuredToken {
				return false, errors.New("issuer KMS type and URI disagree")
			}
		}
	}
	underlying, _ := issuerUnderlyingManager(manager)
	tokenManager, actualToken := underlying.(*pkcs11.PKCS11)
	if configuredToken != actualToken || actualToken && tokenManager == nil {
		return false, errors.New("issuer KMS provider does not match configuration")
	}
	return configuredToken, nil
}

func validateIssuerCertificateProfile(profile string, cert *x509.Certificate) error {
	if cert == nil {
		return errors.New("issuer certificate is absent")
	}
	publicKey, isMLDSA := cert.PublicKey.(*mldsa.PublicKey)
	if profile == "" || profile == "classic" {
		if isMLDSA {
			return &capability.Error{
				Code:   capability.InvalidProfileCode,
				Reason: "issuer key requires an explicit ML-DSA profile",
			}
		}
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
	if !isMLDSA || publicKey == nil ||
		publicKey.Parameters().String() != profile {
		return &capability.Error{
			Code:   capability.InvalidProfileCode,
			Reason: "issuer certificate does not match X.509 profile",
		}
	}
	if !cert.IsCA || cert.KeyUsage&x509.KeyUsageCertSign == 0 ||
		cert.KeyUsage&x509.KeyUsageCRLSign == 0 {
		return errors.New("issuer CA constraints or key usages are invalid")
	}
	return nil
}

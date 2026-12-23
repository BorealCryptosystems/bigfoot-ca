package apiv1

import (
	"bytes"
	"crypto/x509"
	"errors"
	"fmt"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhx509"
)

// ErrX509Variant means that the DER does not match the requested X.509
// representation, or that a caller requested the other representation.
var ErrX509Variant = errors.New("invalid X.509 certificate or request variant")

type certificateVariant interface {
	certificateVariant()
}

type classicCertificate struct{}

func (classicCertificate) certificateVariant() {}

type compositeCertificate struct {
	profile composite.Profile
	limits  composite.DERLimits
}

func (compositeCertificate) certificateVariant() {}

type slhCertificate struct {
	limits composite.DERLimits
}

func (slhCertificate) certificateVariant() {}

// X509Certificate retains the original DER and exactly one parsed form.
// Parsing alone does not establish issuer trust or verify a certificate
// signature. The zero value is invalid.
type X509Certificate struct {
	variant certificateVariant
	rawDER  []byte
}

// ParseClassicCertificate rejects certificates whose signature or public key
// algorithm Go X.509 cannot represent. It therefore cannot silently treat a
// parsed composite certificate as a verified classical certificate.
func ParseClassicCertificate(der []byte) (X509Certificate, error) {
	parsed, err := x509.ParseCertificate(der)
	if err != nil || parsed.PublicKey == nil ||
		parsed.PublicKeyAlgorithm == x509.UnknownPublicKeyAlgorithm ||
		parsed.SignatureAlgorithm == x509.UnknownSignatureAlgorithm {
		return X509Certificate{}, ErrX509Variant
	}
	return X509Certificate{
		variant: classicCertificate{},
		rawDER:  bytes.Clone(der),
	}, nil
}

// ParseCompositeCertificate checks the exact composite profile and retains
// the original DER. The caller must verify its signature and chain against
// the intended issuer before trusting its contents.
func ParseCompositeCertificate(der []byte, profile composite.Profile, limits composite.DERLimits) (X509Certificate, error) {
	certificate, err := ParseCompositeChainMember(der, limits)
	if err != nil {
		return X509Certificate{}, err
	}
	variant, ok := certificate.variant.(compositeCertificate)
	if !ok || variant.profile != profile {
		return X509Certificate{}, ErrX509Variant
	}
	return certificate, nil
}

// ParseCompositeChainMember accepts composite subject keys. A CA signed
// by a non-composite parent retains its mixed representation. The caller
// must separately authenticate the certificate against its parent.
func ParseCompositeChainMember(der []byte, limits composite.DERLimits) (X509Certificate, error) {
	parsed, err := composite.ParseCertificate(der, limits)
	if err != nil {
		mixed, parseErr := ParseMixedCertificate(der, limits)
		if parseErr == nil {
			if _, issuerErr := mixed.CompositeIssuer(); issuerErr == nil {
				return mixed, nil
			}
		}
		return X509Certificate{}, fmt.Errorf("%w: %w", ErrX509Variant, err)
	}
	return X509Certificate{
		variant: compositeCertificate{profile: parsed.Profile(), limits: limits},
		rawDER:  bytes.Clone(der),
	}, nil
}

// ParseSLHCertificate retains a bounded RFC 9909 certificate with an SLH
// subject key or issuer signature. Parsing alone does not establish trust.
func ParseSLHCertificate(der []byte, limits composite.DERLimits) (X509Certificate, error) {
	if _, err := composite.ParseSLHCertificate(der, limits); err != nil {
		return X509Certificate{}, fmt.Errorf("%w: %w", ErrX509Variant, err)
	}
	return X509Certificate{
		variant: slhCertificate{limits: limits},
		rawDER:  bytes.Clone(der),
	}, nil
}

// RawDER returns an independent copy of the original certificate encoding.
func (certificate X509Certificate) RawDER() []byte {
	return bytes.Clone(certificate.rawDER)
}

// Classic returns an independent Go X.509 parse of a classical certificate.
func (certificate X509Certificate) Classic() (*x509.Certificate, error) {
	if _, ok := certificate.variant.(classicCertificate); !ok {
		return nil, ErrX509Variant
	}
	return x509.ParseCertificate(bytes.Clone(certificate.rawDER))
}

// Composite returns a new fork parse. Its signature remains unverified.
func (certificate X509Certificate) Composite() (*composite.Certificate, error) {
	variant, ok := certificate.variant.(compositeCertificate)
	if !ok {
		return nil, ErrX509Variant
	}
	parsed, err := composite.ParseCertificate(bytes.Clone(certificate.rawDER), variant.limits)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrX509Variant, err)
	}
	if parsed.Profile() != variant.profile {
		return nil, ErrX509Variant
	}
	return parsed, nil
}

// SLH returns a new parse of the SLH certificate. Its issuer signature and
// trust path must be checked separately before using signed metadata.
func (certificate X509Certificate) SLH() (*composite.SLHCertificate, error) {
	variant, ok := certificate.variant.(slhCertificate)
	if !ok {
		return nil, ErrX509Variant
	}
	parsed, err := composite.ParseSLHCertificate(bytes.Clone(certificate.rawDER), variant.limits)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrX509Variant, err)
	}
	return parsed, nil
}

type requestVariant interface {
	requestVariant()
}

type classicRequest struct{}

func (classicRequest) requestVariant() {}

type compositeRequest struct {
	profile composite.Profile
	limits  composite.DERLimits
}

func (compositeRequest) requestVariant() {}

type slhRequest struct {
	limits composite.DERLimits
}

func (slhRequest) requestVariant() {}

// X509Request retains the signed CSR DER and exactly one verified request
// form. The zero value is invalid. Verification proves possession of the
// request key, not authorization to issue a certificate.
type X509Request struct {
	variant requestVariant
	rawDER  []byte
}

// ParseClassicRequest verifies the CSR signature with Go X.509.
func ParseClassicRequest(der []byte) (X509Request, error) {
	parsed, err := x509.ParseCertificateRequest(der)
	if err != nil || parsed.PublicKey == nil ||
		parsed.PublicKeyAlgorithm == x509.UnknownPublicKeyAlgorithm ||
		parsed.SignatureAlgorithm == x509.UnknownSignatureAlgorithm ||
		parsed.CheckSignature() != nil {
		return X509Request{}, ErrX509Variant
	}
	return X509Request{
		variant: classicRequest{},
		rawDER:  bytes.Clone(der),
	}, nil
}

// ParseCompositeRequest verifies both signature components and the exact
// profile before the request can enter an issuance path.
func ParseCompositeRequest(der []byte, profile composite.Profile, limits composite.DERLimits) (X509Request, error) {
	request, err := ParseCompositeSubjectRequest(der, limits)
	if err != nil {
		return X509Request{}, err
	}
	if request.variant.(compositeRequest).profile != profile {
		return X509Request{}, ErrX509Variant
	}
	return request, nil
}

// ParseCompositeSubjectRequest derives the subject profile exclusively from
// the CSR and verifies both signatures. The provisioner must still authorize it.
func ParseCompositeSubjectRequest(der []byte, limits composite.DERLimits) (X509Request, error) {
	parsed, err := composite.ParseCertificateRequest(der, limits)
	if err != nil {
		return X509Request{}, fmt.Errorf("%w: %w", ErrX509Variant, err)
	}
	if parsed.VerifySignature(parsed.SubjectPublicKey()) != nil {
		return X509Request{}, ErrX509Variant
	}
	return X509Request{
		variant: compositeRequest{profile: parsed.Profile(), limits: limits},
		rawDER:  bytes.Clone(der),
	}, nil
}

// ParseSLHRequest verifies PoP under bounded DER parsing and retains the
// signed request bytes. Issuance still requires provisioner authorization.
func ParseSLHRequest(der []byte, limits composite.DERLimits) (X509Request, error) {
	if _, err := composite.ParseSLHCertificateRequest(der, limits); err != nil {
		return X509Request{}, fmt.Errorf("%w: %w", ErrX509Variant, err)
	}
	return X509Request{
		variant: slhRequest{limits: limits},
		rawDER:  bytes.Clone(der),
	}, nil
}

// RawDER returns an independent copy of the signed request encoding.
func (request X509Request) RawDER() []byte {
	return bytes.Clone(request.rawDER)
}

// Classic returns an independent Go X.509 parse of a verified CSR.
func (request X509Request) Classic() (*x509.CertificateRequest, error) {
	if _, ok := request.variant.(classicRequest); !ok {
		return nil, ErrX509Variant
	}
	return x509.ParseCertificateRequest(bytes.Clone(request.rawDER))
}

// Composite returns a new parse of a verified composite CSR.
func (request X509Request) Composite() (*composite.CertificateRequest, error) {
	variant, ok := request.variant.(compositeRequest)
	if !ok {
		return nil, ErrX509Variant
	}
	parsed, err := composite.ParseCertificateRequest(bytes.Clone(request.rawDER), variant.limits)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrX509Variant, err)
	}
	if parsed.Profile() != variant.profile ||
		parsed.VerifySignature(parsed.SubjectPublicKey()) != nil {
		return nil, ErrX509Variant
	}
	return parsed, nil
}

// SLH returns a new parse and PoP verification of the signed SLH request.
func (request X509Request) SLH() (*slhx509.Request, error) {
	variant, ok := request.variant.(slhRequest)
	if !ok {
		return nil, ErrX509Variant
	}
	parsed, err := composite.ParseSLHCertificateRequest(
		bytes.Clone(request.rawDER), variant.limits)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrX509Variant, err)
	}
	return parsed, nil
}

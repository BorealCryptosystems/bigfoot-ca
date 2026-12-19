package localkey

import (
	"crypto/x509"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

// CreateCertificate signs a composite certificate with this local key.
// The subject, issuer and DER limits follow composite.CreateCertificate.
func (signer *Signer) CreateCertificate(
	template, parent *x509.Certificate,
	subject *composite.PublicKey,
	limits composite.DERLimits,
) ([]byte, error) {
	if signer == nil || signer.key == nil {
		return nil, composite.ErrKey
	}
	return composite.CreateCertificate(template, parent, subject, signer.key, limits)
}

// CreateCertificateFromIssuer signs using a parsed fork issuer certificate.
func (signer *Signer) CreateCertificateFromIssuer(
	template *x509.Certificate,
	parent *composite.Certificate,
	subject *composite.PublicKey,
	limits composite.DERLimits,
) ([]byte, error) {
	if signer == nil || signer.key == nil {
		return nil, composite.ErrKey
	}
	return composite.CreateCertificateFromIssuer(template, parent, subject, signer.key, limits)
}

// CreateCertificateFromIssuerWithPreSign invokes beforeSign after DER
// preflight and before the software composite key signs either component.
func (signer *Signer) CreateCertificateFromIssuerWithPreSign(
	template *x509.Certificate,
	parent *composite.Certificate,
	subject *composite.PublicKey,
	limits composite.DERLimits,
	beforeSign func(leafDERUpperBound int) error,
) ([]byte, error) {
	if signer == nil || signer.key == nil || beforeSign == nil {
		return nil, composite.ErrKey
	}
	return composite.CreateCertificateFromIssuerWithPreSign(template, parent,
		subject, signer.key, limits, beforeSign)
}

// CreateCertificateRequest signs a CSR with this local key.
func (signer *Signer) CreateCertificateRequest(
	template *x509.CertificateRequest,
	limits composite.DERLimits,
) ([]byte, error) {
	if signer == nil || signer.key == nil {
		return nil, composite.ErrKey
	}
	return composite.CreateCertificateRequest(template, signer.key, limits)
}

// CreateRevocationList signs a CRL with this local key.
func (signer *Signer) CreateRevocationList(
	template *x509.RevocationList,
	issuer *x509.Certificate,
	limits composite.DERLimits,
) ([]byte, error) {
	if signer == nil || signer.key == nil {
		return nil, composite.ErrKey
	}
	return composite.CreateRevocationList(template, issuer, signer.key, limits)
}

// CreateRevocationListFromIssuer signs using a parsed fork issuer certificate.
func (signer *Signer) CreateRevocationListFromIssuer(
	template *x509.RevocationList,
	issuer *composite.Certificate,
	limits composite.DERLimits,
) ([]byte, error) {
	if signer == nil || signer.key == nil {
		return nil, composite.ErrKey
	}
	return composite.CreateRevocationListFromIssuer(template, issuer, signer.key, limits)
}

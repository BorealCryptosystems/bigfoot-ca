package x509util

import (
	"crypto/x509"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

// NewCertificateFromCompositeRequest builds the normal Step-CA template model
// from a composite CSR only after both signature components are verified.
// The final certificate must still be signed and checked by the composite CAS.
func NewCertificateFromCompositeRequest(request *composite.CertificateRequest, opts ...Option) (*Certificate, error) {
	if request == nil || request.SubjectPublicKey() == nil {
		return nil, errors.New("composite certificate request is absent")
	}
	if err := request.VerifySignature(request.SubjectPublicKey()); err != nil {
		return nil, err
	}
	csr, err := x509.ParseCertificateRequest(request.RawDER())
	if err != nil {
		return nil, err
	}
	csr.PublicKey = request.SubjectPublicKey()
	csr.PublicKeyAlgorithm = x509.UnknownPublicKeyAlgorithm
	options, err := new(Options).apply(csr, opts)
	if err != nil {
		return nil, err
	}
	return newCertificateWithOptions(csr, options)
}

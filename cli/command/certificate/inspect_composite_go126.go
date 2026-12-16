//go:build !go1.27

package certificate

import (
	"crypto/x509"
	"io"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

func inspectCompositeCertificate(_ io.Writer, cert *x509.Certificate, _ string, _ bool, _ int64) (bool, error) {
	selected, _, err := compositeCertificateInspection(cert, 0)
	return selected, err
}

func compositeCertificateInspection(cert *x509.Certificate, _ int64) (bool, any, error) {
	if cert == nil {
		return false, nil, nil
	}
	_, selected, err := compositeProfileOID(cert.RawSubjectPublicKeyInfo)
	if !selected && composite.HasRFC10073CertificateSignature(cert.Raw) {
		return true, nil, composite.ErrProfile
	}
	if !selected || err != nil {
		return selected, nil, err
	}
	return true, nil, capability.ToolchainUnavailable()
}

func inspectCompositeRequest(_ io.Writer, csr *x509.CertificateRequest, _ string, _ bool, _ int64) (bool, error) {
	if csr == nil {
		return false, nil
	}
	_, selected, err := compositeProfileOID(csr.RawSubjectPublicKeyInfo)
	if !selected && hasRFC10073RequestSignature(csr.Raw) {
		return true, composite.ErrProfile
	}
	if !selected || err != nil {
		return selected, err
	}
	return true, capability.ToolchainUnavailable()
}

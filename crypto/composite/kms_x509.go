package composite

import "crypto/x509"

// CreateCertificate signs the existing composite certificate format with
// the two KMS component keys bound when the signer was opened.
func (signer *KMSSigner) CreateCertificate(template, parent *x509.Certificate, subject *PublicKey, limits DERLimits) ([]byte, error) {
	if signer == nil {
		return nil, ErrKey
	}
	return createCertificate(template, parent, subject, signer, limits)
}

func (signer *KMSSigner) CreateCertificateFromIssuer(template *x509.Certificate, parent *Certificate, subject *PublicKey, limits DERLimits) ([]byte, error) {
	if signer == nil {
		return nil, ErrKey
	}
	return createCertificateFromIssuer(template, parent, subject, signer, limits)
}

func (signer *KMSSigner) CreateCertificateRequest(template *x509.CertificateRequest, limits DERLimits) ([]byte, error) {
	if signer == nil {
		return nil, ErrKey
	}
	return createCertificateRequest(template, signer, limits)
}

func (signer *KMSSigner) CreateRevocationList(template *x509.RevocationList, certificate *x509.Certificate, limits DERLimits) ([]byte, error) {
	if signer == nil {
		return nil, ErrKey
	}
	return createRevocationList(template, certificate, signer, limits)
}

func (signer *KMSSigner) CreateRevocationListFromIssuer(template *x509.RevocationList, certificate *Certificate, limits DERLimits) ([]byte, error) {
	if signer == nil {
		return nil, ErrKey
	}
	return createRevocationListFromIssuer(template, certificate, signer, limits)
}

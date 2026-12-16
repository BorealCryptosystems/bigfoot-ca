package composite

import (
	"bytes"
	"crypto/x509"
)

func requireIssuerKey(certificate *x509.Certificate, issuer compositeSigner, limits DERLimits) error {
	if certificate == nil || issuer == nil || len(certificate.RawSubjectPublicKeyInfo) == 0 {
		return ErrKey
	}
	spki, err := ParseSubjectPublicKeyInfo(certificate.RawSubjectPublicKeyInfo, limits)
	if err != nil || spki.Profile() != issuer.Profile() {
		return ErrKey
	}
	public, err := issuer.PublicKey()
	if err != nil || !bytes.Equal(spki.Key().Bytes(), public.Bytes()) {
		return ErrKey
	}
	return nil
}

//go:build go1.27

package certificate

import (
	"bytes"
	"crypto/x509"
	"fmt"
)

func isMLDSACertificate(cert *x509.Certificate) bool {
	return cert != nil && (cert.PublicKeyAlgorithm == x509.MLDSA ||
		isMLDSASignature(cert.SignatureAlgorithm))
}

func isMLDSASignature(algorithm x509.SignatureAlgorithm) bool {
	switch algorithm {
	case x509.MLDSA44, x509.MLDSA65, x509.MLDSA87:
		return true
	default:
		return false
	}
}

func validateMLDSACRLIssuer(cert, issuer *x509.Certificate, crl *x509.RevocationList, insecure bool) error {
	if !isMLDSACertificate(cert) {
		return nil
	}
	if insecure {
		return fmt.Errorf("ML-DSA CRL verification requires signature validation")
	}
	if issuer == nil || crl == nil {
		return fmt.Errorf("ML-DSA CRL verification requires an issuing certificate and CRL")
	}
	if !bytes.Equal(cert.RawIssuer, issuer.RawSubject) || !bytes.Equal(crl.RawIssuer, issuer.RawSubject) {
		return fmt.Errorf("ML-DSA certificate and CRL must have the selected issuer")
	}
	if err := cert.CheckSignatureFrom(issuer); err != nil {
		return fmt.Errorf("verify ML-DSA certificate issuer: %w", err)
	}
	return nil
}

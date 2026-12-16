//go:build !go1.27

package certificate

import "crypto/x509"

func isMLDSACertificate(_ *x509.Certificate) bool {
	return false
}

func validateMLDSACRLIssuer(_, _ *x509.Certificate, _ *x509.RevocationList, _ bool) error {
	return nil
}

//go:build !go1.27

package certificate

import (
	"crypto/x509"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

func verifyCompositeIfSelected(_ *cli.Context, cert *x509.Certificate, _ [][]byte) (bool, error) {
	if cert == nil {
		return false, nil
	}
	_, selected, err := compositeProfileOID(cert.RawSubjectPublicKeyInfo)
	if !selected && composite.HasRFC10073CertificateSignature(cert.Raw) {
		return true, composite.ErrProfile
	}
	if !selected {
		return false, nil
	}
	if err != nil {
		return true, err
	}
	return true, capability.ToolchainUnavailable()
}

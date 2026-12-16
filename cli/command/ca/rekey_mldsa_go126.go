//go:build !go1.27

package ca

import (
	"crypto"
	"crypto/x509"

	"github.com/urfave/cli"
)

func selectRekeyMLDSAKeyType(_ *cli.Context, _ *x509.Certificate) (string, error) {
	return "", nil
}

func validateRekeyMLDSAExistingSigner(_ *x509.Certificate, _ crypto.PrivateKey) error {
	return nil
}

func validateRekeyMLDSASigner(_ *x509.Certificate, _ crypto.Signer) error {
	return nil
}

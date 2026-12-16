//go:build !go1.27

package ca

import (
	"crypto/x509"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
)

func persistMLDSARekey(_ *x509.Certificate, _ *x509.CertPool, _ *api.SignResponse, _ any, _, _ string, _ bool, _ []byte) (bool, error) {
	return false, nil
}

func persistMLDSARenew(_ *x509.Certificate, _ *x509.CertPool, _ *api.SignResponse, _ any, _ string, _ []byte) (bool, error) {
	return false, nil
}

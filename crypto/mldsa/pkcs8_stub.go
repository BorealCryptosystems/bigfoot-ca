//go:build !go1.27

package mldsa

import "crypto/x509"

// ParsePKCS8PrivateKey retains Go's supported key formats before Go 1.27.
func ParsePKCS8PrivateKey(der []byte) (any, error) {
	return x509.ParsePKCS8PrivateKey(der)
}

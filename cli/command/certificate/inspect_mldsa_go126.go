//go:build !go1.27

package certificate

import "crypto/x509"

func inspectJSONAlgorithms(value any, _ any, _ x509.SignatureAlgorithm, _ bool) (any, error) {
	return value, nil
}

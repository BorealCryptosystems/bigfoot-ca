package authority

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/keyutil"
	mtctls "github.com/BorealCryptosystems/bigfoot-ca/crypto/mtctls"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
)

// LoadServiceTLSRoot loads one configured HTTPS trust anchor. Its subject
// key may be classical, ML-DSA, or pure SLH-DSA. A composite issuer cannot
// act as this service anchor.
func LoadServiceTLSRoot(path string) (*x509.Certificate, error) {
	encoded, err := readServiceTLSFile(path)
	if err != nil {
		return nil, err
	}
	certificates, err := pemutil.ParseCertificateBundle(encoded)
	if err != nil || len(certificates) != 1 {
		return nil, errors.New("service TLS root must contain one certificate")
	}
	root, err := serviceCertificate(certificates[0])
	if err != nil || !root.BasicConstraintsValid || !root.IsCA || root.KeyUsage&x509.KeyUsageCertSign == 0 {
		return nil, errors.New("service TLS root is not a supported CA")
	}
	return root, nil
}

// VerifyServiceTLSIdentity checks the service key and leaf-first chain
// against its separate root, server authentication usage, and every
// advertised DNS name. It does not fetch certificates or check revocation.
func VerifyServiceTLSIdentity(identity *tls.Certificate, root *x509.Certificate, names []string) error {
	if identity == nil || identity.Leaf == nil || len(identity.Certificate) == 0 ||
		root == nil || !root.IsCA || !root.BasicConstraintsValid ||
		root.KeyUsage&x509.KeyUsageCertSign == 0 || len(names) == 0 {
		return errors.New("service TLS identity, root, or DNS names are absent")
	}
	// Verify the key against the transmitted bytes, even if the caller supplied
	// a separately constructed or modified Leaf cache.
	leaf, err := x509.ParseCertificate(identity.Certificate[0])
	if err != nil {
		return errors.New("invalid service TLS leaf")
	}
	leaf, err = serviceCertificate(leaf)
	if err != nil || !bytes.Equal(identity.Leaf.Raw, identity.Certificate[0]) ||
		!keyutil.Equal(leaf.PublicKey, identity.Leaf.PublicKey) ||
		keyutil.VerifyPair(leaf.PublicKey, identity.PrivateKey) != nil {
		return errors.New("service TLS leaf and key do not match")
	}
	anchors := x509.NewCertPool()
	anchors.AddCert(root)
	intermediates := x509.NewCertPool()
	chain := []*x509.Certificate{leaf}
	for _, encoded := range identity.Certificate[1:] {
		certificate, err := x509.ParseCertificate(encoded)
		if err != nil {
			return err
		}
		intermediates.AddCert(certificate)
		chain = append(chain, certificate)
	}
	now := time.Now()
	for _, name := range names {
		if name == "" {
			return errors.New("service TLS DNS name is absent")
		}
		opts := x509.VerifyOptions{
			Roots:         anchors,
			Intermediates: intermediates,
			DNSName:       name,
			CurrentTime:   now,
			KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		if _, err := mtctls.VerifyServerPath(chain, opts, []*x509.Certificate{root}); err != nil {
			return errors.New("service TLS certificate does not match its root or DNS names")
		}
	}
	return nil
}

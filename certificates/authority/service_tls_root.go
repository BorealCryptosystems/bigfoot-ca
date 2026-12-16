package authority

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"os"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
)

// LoadServiceTLSRoot loads only a classical trust anchor for the HTTPS
// service. The composite issuer root remains a different CA object.
func LoadServiceTLSRoot(path string) (*x509.Certificate, error) {
	if path == "" {
		return nil, errors.New("service TLS root is absent")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	encoded, err := io.ReadAll(io.LimitReader(file, config.MaxConfigurationFileSize+1))
	if err != nil || len(encoded) == 0 || len(encoded) > config.MaxConfigurationFileSize {
		return nil, errors.New("service TLS root size is invalid")
	}
	certificates, err := pemutil.ParseCertificateBundle(encoded)
	if err != nil || len(certificates) != 1 {
		return nil, errors.New("service TLS root must contain one certificate")
	}
	root := certificates[0]
	if root == nil || root.PublicKey == nil ||
		root.PublicKeyAlgorithm == x509.UnknownPublicKeyAlgorithm ||
		root.SignatureAlgorithm == x509.UnknownSignatureAlgorithm ||
		!root.IsCA || root.KeyUsage&x509.KeyUsageCertSign == 0 {
		return nil, errors.New("service TLS root is not a classical CA")
	}
	switch root.PublicKeyAlgorithm {
	case x509.RSA, x509.ECDSA, x509.Ed25519:
	default:
		return nil, errors.New("service TLS root key is not classical")
	}
	return root, nil
}

// VerifyServiceTLSIdentity checks the service certificate against its
// separately configured classical root and every advertised DNS name.
func VerifyServiceTLSIdentity(identity *tls.Certificate, root *x509.Certificate, names []string) error {
	if identity == nil || identity.Leaf == nil || root == nil || len(names) == 0 {
		return errors.New("service TLS identity, root, or DNS names are absent")
	}
	anchors := x509.NewCertPool()
	anchors.AddCert(root)
	intermediates := x509.NewCertPool()
	for _, encoded := range identity.Certificate[1:] {
		certificate, err := x509.ParseCertificate(encoded)
		if err != nil {
			return err
		}
		intermediates.AddCert(certificate)
	}
	for _, name := range names {
		if name == "" {
			return errors.New("service TLS DNS name is absent")
		}
		if _, err := identity.Leaf.Verify(x509.VerifyOptions{
			Roots: anchors, Intermediates: intermediates,
			DNSName: name, CurrentTime: time.Now(),
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}); err != nil {
			return errors.New("service TLS certificate does not match its root or DNS names")
		}
	}
	return nil
}

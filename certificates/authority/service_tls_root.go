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
// key may be classical, ML-DSA, or pure SLH-DSA for a CA. A dedicated
// self-signed Ed25519 server leaf can instead pin exactly one identity.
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
	if err != nil || !validServiceAnchor(root, time.Now()) {
		return nil, errors.New("unsupported service TLS trust anchor")
	}
	return root, nil
}

// A leaf pin grants no signing authority. X.509 verification normally
// trusts an anchor without verifying its own signature, so check it here.
func validServiceAnchor(root *x509.Certificate, now time.Time) bool {
	if root == nil || !root.BasicConstraintsValid {
		return false
	}
	if root.IsCA {
		return root.KeyUsage&x509.KeyUsageCertSign != 0
	}
	return root.PublicKeyAlgorithm == x509.Ed25519 &&
		root.SignatureAlgorithm == x509.PureEd25519 &&
		root.KeyUsage == x509.KeyUsageDigitalSignature &&
		len(root.ExtKeyUsage) == 1 && root.ExtKeyUsage[0] == x509.ExtKeyUsageServerAuth &&
		len(root.UnknownExtKeyUsage) == 0 && len(root.UnhandledCriticalExtensions) == 0 &&
		(len(root.DNSNames) != 0 || len(root.IPAddresses) != 0) &&
		!now.Before(root.NotBefore) && now.Before(root.NotAfter) &&
		bytes.Equal(root.RawIssuer, root.RawSubject) &&
		root.CheckSignature(root.SignatureAlgorithm, root.RawTBSCertificate, root.Signature) == nil
}

// VerifyServiceTLSIdentity checks the service key and leaf-first chain
// against its separate root, server authentication usage, and every
// advertised DNS name. It does not fetch certificates or check revocation.
func VerifyServiceTLSIdentity(identity *tls.Certificate, root *x509.Certificate, names []string) error {
	if identity == nil || identity.Leaf == nil || len(identity.Certificate) == 0 ||
		root == nil || len(names) == 0 {
		return errors.New("service TLS identity, root, or DNS names are absent")
	}
	// Classify the anchor from the configured bytes, never mutable CA flags.
	now := time.Now()
	parsed, err := x509.ParseCertificate(root.Raw)
	if err != nil {
		return errors.New("invalid service TLS trust anchor")
	}
	root, err = serviceCertificate(parsed)
	if err != nil || !validServiceAnchor(root, now) {
		return errors.New("unsupported service TLS trust anchor")
	}
	if !root.IsCA && (len(identity.Certificate) != 1 || !bytes.Equal(root.Raw, identity.Certificate[0])) {
		return errors.New("service TLS certificate does not match the pinned leaf")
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

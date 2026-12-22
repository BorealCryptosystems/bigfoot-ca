package authority

import (
	"bytes"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/fileutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/keyutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

func readServiceTLSFile(path string) ([]byte, error) {
	if path == "" {
		return nil, errors.New("service TLS file path is absent")
	}
	file, err := fileutil.OpenRegularReadOnly(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, config.MaxConfigurationFileSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) == 0 || len(data) > config.MaxConfigurationFileSize {
		return nil, errors.New("service TLS file size is invalid")
	}
	return data, nil
}

// serviceCertificate resolves the subject key from signed DER. Go's parser
// can leave the SLH-DSA key or signature algorithm unknown. Resolving that
// metadata never establishes trust in the certificate or its issuer.
func serviceCertificate(cert *x509.Certificate) (*x509.Certificate, error) {
	if cert == nil {
		return nil, errors.New("service TLS certificate is absent")
	}
	if cert.PublicKey == nil || cert.SignatureAlgorithm == x509.UnknownSignatureAlgorithm {
		parsed, err := composite.ParseSLHCertificate(cert.Raw, issuerDERLimits)
		if err != nil {
			return nil, errors.New("unsupported service TLS certificate")
		}
		cert, err = parsed.Metadata()
		if err != nil {
			return nil, errors.New("invalid service TLS certificate key")
		}
	}
	if key, ok := cert.PublicKey.(*slhdsa.PublicKey); ok {
		if key.Profile().Mode() != slhdsa.Pure {
			return nil, errors.New("service TLS requires pure SLH-DSA")
		}
		return cert, nil
	}
	switch cert.PublicKeyAlgorithm {
	case x509.RSA, x509.ECDSA, x509.Ed25519, x509.MLDSA:
		return cert, nil
	default:
		return nil, errors.New("unsupported service TLS key")
	}
}

// loadServiceTLSCertificate binds the encrypted service key to its leaf
// without serializing a plaintext private key. Clearing transient buffers
// is best effort. Go does not guarantee erasure.
func loadServiceTLSCertificate(settings *config.ServiceTLSConfig, password []byte) (*tls.Certificate, error) {
	if settings == nil || settings.Cert == "" || settings.Key == "" || settings.Root == "" || len(password) == 0 {
		return nil, errors.New("separate service TLS identity is incomplete")
	}
	certificatePEM, err := readServiceTLSFile(settings.Cert)
	if err != nil {
		return nil, err
	}
	if len(certificatePEM) > composite.MaxTransportPEMBundleBytes {
		return nil, errors.New("service TLS certificate bundle exceeds transport limits")
	}
	keyPEM, err := readServiceTLSFile(settings.Key)
	if err != nil {
		return nil, err
	}
	defer clear(keyPEM)
	block, rest := pem.Decode(keyPEM)
	if block == nil || len(bytes.TrimSpace(rest)) != 0 ||
		block.Type != "ENCRYPTED PRIVATE KEY" && block.Headers["Proc-Type"] != "4,ENCRYPTED" {
		return nil, errors.New("service TLS key must be one encrypted PEM block")
	}
	key, err := pemutil.Parse(keyPEM, pemutil.WithPassword(password))
	if err != nil {
		return nil, errors.New("service TLS key cannot be opened")
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, errors.New("service TLS key is not a signer")
	}
	bundle, err := pemutil.ParseCertificateBundle(certificatePEM)
	if err != nil || len(bundle) == 0 {
		return nil, errors.New("invalid service TLS certificate bundle")
	}
	leaf, err := serviceCertificate(bundle[0])
	if err != nil {
		return nil, err
	}
	if err := keyutil.VerifyPair(leaf.PublicKey, signer); err != nil {
		return nil, errors.New("service TLS private key does not match the leaf")
	}
	identity := &tls.Certificate{
		Certificate: make([][]byte, len(bundle)),
		PrivateKey:  signer,
		Leaf:        leaf,
	}
	for i, cert := range bundle {
		identity.Certificate[i] = cert.Raw
	}
	if err := composite.CheckTransportChain(identity.Certificate); err != nil {
		return nil, errors.New("service TLS chain exceeds transport limits")
	}
	return identity, nil
}

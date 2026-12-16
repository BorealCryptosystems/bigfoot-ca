package authority

import (
	"bytes"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"os"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
)

func readServiceTLSFile(path string) ([]byte, error) {
	if path == "" {
		return nil, errors.New("service TLS file path is absent")
	}
	file, err := os.Open(path)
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

// loadServiceTLSCertificate reads a classical service identity without
// placing a second private key on disk. Only transient process buffers hold
// its decrypted material; Go does not guarantee their erasure.
func loadServiceTLSCertificate(settings *config.ServiceTLSConfig, password []byte) (*tls.Certificate, error) {
	if settings == nil || settings.Cert == "" || settings.Key == "" || settings.Root == "" || len(password) == 0 {
		return nil, errors.New("separate service TLS identity is incomplete")
	}
	certificatePEM, err := readServiceTLSFile(settings.Cert)
	if err != nil {
		return nil, err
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
	serialized, err := pemutil.Serialize(signer)
	if err != nil {
		return nil, err
	}
	defer clear(serialized.Bytes)
	plainKeyPEM := pem.EncodeToMemory(serialized)
	defer clear(plainKeyPEM)
	identity, err := tls.X509KeyPair(certificatePEM, plainKeyPEM)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(identity.Certificate[0])
	if err != nil {
		return nil, err
	}
	switch leaf.PublicKeyAlgorithm {
	case x509.RSA, x509.ECDSA, x509.Ed25519:
	default:
		return nil, errors.New("service TLS certificate key is not classical")
	}
	identity.Leaf = leaf
	return &identity, nil
}

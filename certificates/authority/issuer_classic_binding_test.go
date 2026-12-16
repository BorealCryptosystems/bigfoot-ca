package authority

import (
	"context"
	"crypto"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/keyutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/softkms"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/x509util"
)

func TestLoadClassicIssuerSignerBinding(t *testing.T) {
	manager, err := softkms.New(context.Background(), apiv1.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = manager.Close() })
	createKey := func(name string) (crypto.Signer, string) {
		t.Helper()
		response, err := manager.CreateKey(&apiv1.CreateKeyRequest{
			SignatureAlgorithm: apiv1.ECDSAWithSHA256,
		})
		if err != nil {
			t.Fatal(err)
		}
		signer, ok := response.PrivateKey.(crypto.Signer)
		if !ok {
			t.Fatal("software KMS did not return a signer")
		}
		path := filepath.Join(t.TempDir(), name)
		if _, err := pemutil.Serialize(response.PrivateKey,
			pemutil.WithPKCS8(true), pemutil.ToFile(path, 0o600)); err != nil {
			t.Fatal(err)
		}
		return signer, path
	}
	key, path := createKey("issuer.pem")
	_, wrongPath := createKey("other.pem")
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "classic issuer"},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	cert, err := x509util.CreateCertificate(template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	a := &Authority{
		config: &config.Config{
			IntermediateKey: path,
			AuthorityConfig: &config.AuthConfig{
				X509Profile: "classic",
			},
		},
		keyManager: manager,
	}
	loaded, err := a.loadIssuerSigner(cert)
	if err != nil {
		t.Fatal(err)
	}
	if err := keyutil.VerifyPair(cert.PublicKey, loaded); err != nil {
		t.Fatal(err)
	}
	a.config.IntermediateKey = wrongPath
	if signer, err := a.loadIssuerSigner(cert); signer != nil || err == nil ||
		!strings.Contains(err.Error(), "signing key does not match expected public key") {
		t.Fatalf("mismatched classical issuer key was not rejected for key mismatch: %v", err)
	}
}

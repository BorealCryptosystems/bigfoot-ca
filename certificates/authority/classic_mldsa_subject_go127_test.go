//go:build go1.27

package authority

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/softcas"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

func TestClassicIssuerAcceptsMLDSASubject(t *testing.T) {
	manager := issuerTestManager(t)
	issuerKey, keyPath := issuerTestKey(t, manager, apiv1.ECDSAWithSHA256)
	issuer := issuerTestCertificate(t, issuerKey)
	issuerPath := filepath.Join(t.TempDir(), "issuer.crt")
	data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issuer.Raw})
	if err := os.WriteFile(issuerPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{
		SkipValidation:   true,
		CommonName:       "localhost",
		DNSNames:         []string{"localhost"},
		Root:             []string{issuerPath},
		IntermediateCert: issuerPath,
		IntermediateKey:  keyPath,
		AuthorityConfig:  &config.AuthConfig{X509Profile: "classic"},
	}
	a, err := NewEmbedded(WithConfig(cfg))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.CloseForReload)
	if _, ok := a.x509CAService.(*softcas.SoftCAS); !ok {
		t.Fatal("the authority did not initialize its real software CA service")
	}
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		DNSNames: []string{"example.test"},
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	validity := provisioner.CertificateModifierFunc(func(cert *x509.Certificate, _ provisioner.SignOptions) error {
		cert.NotBefore = now.Add(-time.Minute)
		cert.NotAfter = now.Add(30 * time.Minute)
		return nil
	})
	jwk := &provisioner.JWK{ID: "test-jwk", Name: "test-jwk"}
	chain, err := a.SignWithContext(context.Background(), csr, provisioner.SignOptions{}, jwk, validity)
	if err != nil || len(chain) != 2 {
		t.Fatalf("classic issuer refused ML-DSA subject: chain=%d error=%v", len(chain), err)
	}
	if _, ok := chain[0].PublicKey.(*mldsa.PublicKey); !ok {
		t.Fatal("terminal key is not ML-DSA")
	}
	if chain[0].SignatureAlgorithm != issuer.SignatureAlgorithm {
		t.Fatalf("terminal signature does not use classic issuer: %v", chain[0].SignatureAlgorithm)
	}
	roots := x509.NewCertPool()
	roots.AddCert(issuer)
	if _, err := chain[0].Verify(x509.VerifyOptions{
		Roots: roots, DNSName: "example.test",
	}); err != nil {
		t.Fatalf("classic issuer chain invalid: %v", err)
	}
}

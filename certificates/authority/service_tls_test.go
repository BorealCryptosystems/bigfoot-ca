package authority

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
)

func TestLoadServiceTLSCertificate(t *testing.T) {
	password := make([]byte, 32)
	if _, err := rand.Read(password); err != nil {
		t.Fatal(err)
	}
	defer clear(password)
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "service.example.invalid"},
		DNSNames:     []string{"service.example.invalid"},
		NotBefore:    now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	certificateDER, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatal(err)
	}
	privateDER, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(privateDER)
	encrypted, err := pemutil.EncryptPKCS8PrivateKey(rand.Reader, privateDER, password, x509.PEMCipherAES256)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	certificatePath := filepath.Join(root, "service.crt")
	keyPath := filepath.Join(root, "service.key")
	if err := os.WriteFile(certificatePath, pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE", Bytes: certificateDER,
	}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(encrypted), 0600); err != nil {
		t.Fatal(err)
	}
	settings := &config.ServiceTLSConfig{
		Cert: certificatePath, Key: keyPath, Root: certificatePath,
	}
	identity, err := loadServiceTLSCertificate(settings, password)
	if err != nil || identity.Leaf == nil || identity.Leaf.Subject.CommonName != template.Subject.CommonName {
		t.Fatalf("classical service TLS identity: %v", err)
	}
	a := &Authority{
		config: &config.Config{
			AuthorityConfig: &config.AuthConfig{X509Profile: "id-MLDSA44-Ed25519-SHA512"},
			ServiceTLS:      settings,
			DNSNames:        []string{"service.example.invalid"},
		},
		password: password,
	}
	fromAuthority, err := a.GetTLSCertificate()
	if err != nil || fromAuthority.Leaf == nil || fromAuthority.Leaf.PublicKeyAlgorithm != x509.Ed25519 {
		t.Fatalf("composite authority service TLS identity: %v", err)
	}
	wrong := make([]byte, len(password))
	if _, err := rand.Read(wrong); err != nil {
		t.Fatal(err)
	}
	defer clear(wrong)
	if _, err := loadServiceTLSCertificate(settings, wrong); err == nil {
		t.Fatal("wrong TLS key password accepted")
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{
		Type: "PRIVATE KEY", Bytes: privateDER,
	}), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadServiceTLSCertificate(settings, password); err == nil {
		t.Fatal("unencrypted service key accepted")
	}
	settings.Root = ""
	if _, err := loadServiceTLSCertificate(settings, password); err == nil {
		t.Fatal("service TLS root omitted")
	}
}

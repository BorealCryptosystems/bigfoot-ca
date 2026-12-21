package authority

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite/localkey"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
)

func TestCompositeAuthorityStartupFromConfiguration(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("composite authority requires Go 1.27")
	}
	for _, profile := range []composite.Profile{
		composite.MLDSA44Ed25519,
		composite.MLDSA65P256,
		composite.MLDSA87P384,
	} {
		name, _ := profile.Name()
		t.Run(name, func(t *testing.T) {
			folder := t.TempDir()
			passwordBytes := make([]byte, 32)
			if _, err := rand.Read(passwordBytes); err != nil {
				t.Fatal(err)
			}
			defer clear(passwordBytes)
			password := base64.RawStdEncoding.EncodeToString(passwordBytes)
			issuerKeyPath := filepath.Join(folder, "issuer.key")
			spki, err := localkey.CreateEncrypted(issuerKeyPath, profile, []byte(password))
			if err != nil {
				t.Fatal(err)
			}
			issuerKey, err := localkey.OpenEncrypted(issuerKeyPath, profile, spki, []byte(password))
			if err != nil {
				t.Fatal(err)
			}
			rootDER, err := issuerKey.CreateCertificate(&x509.Certificate{
				SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "composite root"},
				NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(48 * time.Hour),
				IsCA: true, BasicConstraintsValid: true,
				KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			}, nil, issuerKey.PublicKey(), issuerDERLimits)
			if err != nil {
				t.Fatal(err)
			}
			issuerCertPath := filepath.Join(folder, "issuer.crt")
			if err := os.WriteFile(issuerCertPath, pem.EncodeToMemory(&pem.Block{
				Type: "CERTIFICATE", Bytes: rootDER,
			}), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := LoadServiceTLSRoot(issuerCertPath); err == nil {
				t.Fatal("composite issuer accepted as service TLS trust anchor")
			}
			servicePublic, servicePrivate, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			serviceDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
				SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "ca.example.invalid"},
				DNSNames:  []string{"ca.example.invalid"},
				NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
				IsCA: true, BasicConstraintsValid: true,
				KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
			}, &x509.Certificate{
				SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "ca.example.invalid"},
				DNSNames:  []string{"ca.example.invalid"},
				NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
				IsCA: true, BasicConstraintsValid: true,
				KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
			}, servicePublic, servicePrivate)
			if err != nil {
				t.Fatal(err)
			}
			serviceCertPath := filepath.Join(folder, "service.crt")
			serviceKeyPath := filepath.Join(folder, "service.key")
			if err := os.WriteFile(serviceCertPath, pem.EncodeToMemory(&pem.Block{
				Type: "CERTIFICATE", Bytes: serviceDER,
			}), 0600); err != nil {
				t.Fatal(err)
			}
			privateDER, err := x509.MarshalPKCS8PrivateKey(servicePrivate)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(privateDER)
			encrypted, err := pemutil.EncryptPKCS8PrivateKey(
				rand.Reader, privateDER, []byte(password), x509.PEMCipherAES256,
			)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(serviceKeyPath, pem.EncodeToMemory(encrypted), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := loadServiceTLSCertificate(&config.ServiceTLSConfig{
				Cert: issuerCertPath,
				Key:  issuerKeyPath,
				Root: serviceCertPath,
			}, []byte(password)); err == nil || err.Error() != "service TLS key cannot be opened" {
				t.Fatalf("composite issuer key refusal: %v", err)
			}
			if _, err := loadServiceTLSCertificate(&config.ServiceTLSConfig{
				Cert: issuerCertPath,
				Key:  serviceKeyPath,
				Root: serviceCertPath,
			}, []byte(password)); err == nil || strings.Contains(err.Error(), "service TLS key cannot be opened") {
				t.Fatalf("composite certificate refusal with valid classical key: %v", err)
			}
			cfg := &config.Config{
				Root:             []string{issuerCertPath},
				IntermediateCert: issuerCertPath, IntermediateKey: issuerKeyPath,
				Address:       "127.0.0.1:0",
				ACMEAddress:   "127.0.0.1:0",
				ACMEPublicURL: "https://ca.example.invalid:8443",
				DNSNames:      []string{"ca.example.invalid"},
				Password:        password,
				AuthorityConfig: &config.AuthConfig{X509Profile: name},
				ServiceTLS: &config.ServiceTLSConfig{
					Cert: serviceCertPath, Key: serviceKeyPath, Root: serviceCertPath,
				},
				DB: &db.Config{Type: "bbolt", DataSource: filepath.Join(folder, "ca.db")},
			}
			cfg.Init()
			configurationPath := filepath.Join(folder, "ca.json")
			if err := cfg.Save(configurationPath); err != nil {
				t.Fatal(err)
			}
			loaded, err := config.LoadConfiguration(configurationPath)
			if err != nil {
				t.Fatalf("composite ca.json load: %v", err)
			}
			a, err := New(loaded)
			if err != nil {
				t.Fatalf("composite authority startup: %v", err)
			}
			t.Cleanup(func() { _ = a.Shutdown() })
			if got, ok := a.CompositeX509Profile(); !ok || got != name {
				t.Fatalf("active profile: %q, %v", got, ok)
			}
			identity, err := a.GetTLSCertificate()
			if err != nil || identity.Leaf.PublicKeyAlgorithm != x509.Ed25519 ||
				bytes.Equal(identity.Leaf.Raw, rootDER) {
				t.Fatalf("service TLS identity was not separate: %v", err)
			}
		})
	}
}

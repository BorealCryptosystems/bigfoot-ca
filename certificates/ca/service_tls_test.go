package ca

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
)

func TestLoadServiceTLSRoot(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "classical service root"},
		NotBefore:    now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(t.TempDir(), "service-root.pem")
	if err := os.WriteFile(root, pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE", Bytes: der,
	}), 0600); err != nil {
		t.Fatal(err)
	}
	parsed, err := authority.LoadServiceTLSRoot(root)
	if err != nil || parsed.Subject.CommonName != template.Subject.CommonName {
		t.Fatalf("classical TLS root: %v", err)
	}
	serverPublic, serverPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serverDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "service.example.invalid"},
		DNSNames:     []string{"service.example.invalid"},
		NotBefore:    now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, template, serverPublic, private)
	if err != nil {
		t.Fatal(err)
	}
	server, err := x509.ParseCertificate(serverDER)
	if err != nil {
		t.Fatal(err)
	}
	identity := &tls.Certificate{
		Certificate: [][]byte{serverDER, der},
		PrivateKey:  serverPrivate,
		Leaf:        server,
	}
	if err := authority.VerifyServiceTLSIdentity(identity, parsed, []string{"service.example.invalid"}); err != nil {
		t.Fatal(err)
	}
	missingKey := *identity
	missingKey.PrivateKey = nil
	if err := authority.VerifyServiceTLSIdentity(&missingKey, parsed, []string{"service.example.invalid"}); err == nil {
		t.Fatal("missing service private key accepted")
	}
	if err := authority.VerifyServiceTLSIdentity(identity, parsed, []string{"other.example.invalid"}); err == nil {
		t.Fatal("wrong service TLS name accepted")
	}
	if err := authority.VerifyServiceTLSIdentity(identity, nil, []string{"service.example.invalid"}); err == nil {
		t.Fatal("missing service TLS root accepted")
	}
	if _, err := authority.LoadServiceTLSRoot(""); err == nil {
		t.Fatal("missing service root accepted")
	}
	if err := os.WriteFile(root, append(pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE", Bytes: der,
	}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := authority.LoadServiceTLSRoot(root); err == nil {
		t.Fatal("ambiguous service root bundle accepted")
	}
	if err := os.WriteFile(root, []byte("not a certificate"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := authority.LoadServiceTLSRoot(root); err == nil {
		t.Fatal("malformed service root accepted")
	}
}

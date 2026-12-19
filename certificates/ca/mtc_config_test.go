// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
)

func TestPublicMTCCAExtension(t *testing.T) {
	oid := asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 64829, 2, 2}
	prefix := "https://ca.example.test/mtc"
	value, err := asn1.Marshal([]asn1.RawValue{{
		Class: 0, Tag: asn1.TagIA5String, Bytes: []byte(prefix),
	}})
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{
		IsCA:       true,
		Extensions: []pkix.Extension{{Id: oid, Critical: false, Value: value}},
	}
	if !hasPublicMTCCAExtension(cert, prefix) {
		t.Fatal("configured noncritical extension rejected")
	}
	cert.Extensions[0].Critical = true
	if hasPublicMTCCAExtension(cert, prefix) {
		t.Fatal("critical C2SP extension accepted")
	}
	cert.Extensions[0].Critical = false
	if hasPublicMTCCAExtension(cert, "https://other.example.test/mtc") {
		t.Fatal("wrong CA prefix accepted")
	}
	cert.Extensions[0].Id = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 64829, 2, 3}
	if hasPublicMTCCAExtension(cert, prefix) {
		t.Fatal("unrelated extension accepted")
	}
	cert.Extensions[0].Id = oid
	cert.Extensions[0].Value = []byte{5, 0}
	if hasPublicMTCCAExtension(cert, prefix) {
		t.Fatal("malformed C2SP extension accepted")
	}
	cert.Extensions[0].Value = value
	cert.Extensions = append(cert.Extensions, cert.Extensions[0])
	if hasPublicMTCCAExtension(cert, prefix) {
		t.Fatal("duplicate C2SP extension accepted")
	}
	cert.Extensions = cert.Extensions[:1]
	cert.Extensions[0].Value = []byte{0x30, 0}
	if hasPublicMTCCAExtension(cert, prefix) {
		t.Fatal("empty C2SP URL list accepted")
	}
	rootPrefix := "https://ca.example.test"
	rootValue, err := asn1.Marshal([]asn1.RawValue{{
		Class: 0, Tag: asn1.TagIA5String, Bytes: []byte(rootPrefix),
	}})
	if err != nil {
		t.Fatal(err)
	}
	cert.Extensions[0].Value = rootValue
	if !hasPublicMTCCAExtension(cert, rootPrefix) {
		t.Fatal("root C2SP prefix rejected")
	}
	cert.Extensions[0].Value = value
	cert.IsCA = false
	if hasPublicMTCCAExtension(cert, prefix) {
		t.Fatal("non-CA extension accepted")
	}
}

func mtcTestTLSIdentity(t *testing.T, root *x509.Certificate,
	rootKey ed25519.PrivateKey, serial int64, usages []x509.ExtKeyUsage,
) tls.Certificate {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: "MTC test service"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  usages,
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, root,
		public, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der, root.Raw},
		PrivateKey:  private, Leaf: leaf,
	}
}

func mtcTestRoot(t *testing.T) (*x509.Certificate, ed25519.PrivateKey) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "MTC test root"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageCertSign,
		IsCA:         true, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template,
		public, private)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return root, private
}

func writeMTCIdentity(t *testing.T, dir, name string,
	identity tls.Certificate,
) (string, string) {
	t.Helper()
	certificatePath := filepath.Join(dir, name+".crt")
	keyPath := filepath.Join(dir, name+".key")
	var encoded []byte
	for _, der := range identity.Certificate {
		encoded = append(encoded, pem.EncodeToMemory(&pem.Block{
			Type: "CERTIFICATE", Bytes: der,
		})...)
	}
	if err := os.WriteFile(certificatePath, encoded, 0600); err != nil {
		t.Fatal(err)
	}
	key, err := pemutil.Serialize(identity.PrivateKey,
		pemutil.WithPassword([]byte("password")))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(key), 0600); err != nil {
		t.Fatal(err)
	}
	return certificatePath, keyPath
}

func TestMTCNonLocalDistributionServerIdentity(t *testing.T) {
	service, _, _, _ := mtcLabFixture(t)
	config := &config.MTCDistributionConfig{
		Address:            "0.0.0.0:9443",
		ServerName:         "localhost",
		ServerCert:         service.ServerCert,
		ServerKey:          service.ServerKey,
		ClientRoot:         service.ClientRoot,
		ReaderCerts:        []string{service.GuardClientCert},
		MaxResponseBytes:   64 << 10,
		MaxConcurrent:      2,
		MaxActiveLandmarks: 8,
		ReadHeaderTimeout:  &provisioner.Duration{Duration: time.Second},
		ReadTimeout:        &provisioner.Duration{Duration: 2 * time.Second},
		WriteTimeout:       &provisioner.Duration{Duration: 2 * time.Second},
		IdleTimeout:        &provisioner.Duration{Duration: 2 * time.Second},
	}
	if _, err := loadMTCDistributionOptions(config, []byte("password")); err != nil {
		t.Fatalf("nonlocal distribution server identity rejected: %v", err)
	}
	config.ServerName = "wrong.example.test"
	if _, err := loadMTCDistributionOptions(config, []byte("password")); err == nil {
		t.Fatal("nonlocal distribution accepted a mismatched server certificate")
	}
}

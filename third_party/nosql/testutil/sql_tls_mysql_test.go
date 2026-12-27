//go:build !nomysql

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package testutil

import (
	"crypto/ecdsa"
	"crypto/elliptic"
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
)

func TestMySQLTestTLSConfig(t *testing.T) {
	directory := t.TempDir()
	missing := filepath.Join(directory, "missing.pem")
	if config, err := mysqlTestTLSConfig(missing); err == nil || config != nil {
		t.Fatal("missing trust root accepted")
	}
	invalid := filepath.Join(directory, "invalid.pem")
	if err := os.WriteFile(invalid, []byte("not a certificate"), 0600); err != nil {
		t.Fatal(err)
	}
	if config, err := mysqlTestTLSConfig(invalid); err == nil || config != nil {
		t.Fatal("malformed trust root accepted")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	certificate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "integration fixture root"},
		NotBefore:             time.Unix(1, 0),
		NotAfter:              time.Unix(2, 0),
		BasicConstraintsValid: true,
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, certificate, certificate, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	public := filepath.Join(directory, "root.pem")
	if err := os.WriteFile(public, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	configuration, err := mysqlTestTLSConfig(public)
	if err != nil {
		t.Fatal(err)
	}
	if configuration.InsecureSkipVerify || configuration.ServerName != "localhost" ||
		configuration.MinVersion != tls.VersionTLS12 || configuration.RootCAs == nil {
		t.Fatal("fixture TLS verification contract changed")
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	expected := x509.NewCertPool()
	expected.AddCert(parsed)
	if !configuration.RootCAs.Equal(expected) {
		t.Fatal("configured trust root differs")
	}
}

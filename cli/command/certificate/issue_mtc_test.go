// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package certificate

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
)

func TestMTCIssueCSRAndOrderIdentifiers(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader,
		&x509.CertificateRequest{
			DNSNames:    []string{"example.test"},
			IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		}, private)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "request.pem")
	encoded := pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE REQUEST", Bytes: der,
	})
	if err := os.WriteFile(path, encoded, 0600); err != nil {
		t.Fatal(err)
	}
	csr, err := readMTCIssueCSR(path, int64(len(encoded)))
	if err != nil || !bytes.Equal(csr.Raw, der) {
		t.Fatalf("valid signed MTC CSR rejected: %v", err)
	}
	request, err := mtcNewOrderRequest(csr)
	if err != nil || len(request.Identifiers) != 2 ||
		request.Identifiers[0] != (acme.Identifier{
			Type: acme.DNS, Value: "example.test"}) ||
		request.Identifiers[1] != (acme.Identifier{
			Type: acme.IP, Value: "127.0.0.1"}) {
		t.Fatalf("CSR identifiers not preserved: %+v, %v", request, err)
	}
	if _, err := readMTCIssueCSR(path, int64(len(encoded)-1)); err == nil {
		t.Fatal("oversized CSR file accepted")
	}
	for _, invalid := range []*x509.CertificateRequest{
		{},
		{DNSNames: []string{"*.example.test"}},
		{EmailAddresses: []string{"person@example.test"}},
	} {
		if _, err := mtcNewOrderRequest(invalid); err == nil {
			t.Fatalf("unsupported CSR identifiers accepted: %+v", invalid)
		}
	}
}

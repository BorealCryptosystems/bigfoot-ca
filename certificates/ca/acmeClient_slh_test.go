// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"encoding/pem"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

func TestACMESLHChainFraming(t *testing.T) {
	first := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{1}})
	second := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{2}})
	chain, err := decodeSLHACMEChain(bytes.Join([][]byte{first, second}, []byte("\r\n")))
	if err != nil || len(chain) != 2 || !bytes.Equal(chain[0], []byte{1}) || !bytes.Equal(chain[1], []byte{2}) {
		t.Fatal("certificate order was not preserved")
	}
	limit := composite.MaxTransportCertificates
	if chain, err := decodeSLHACMEChain(bytes.Repeat(first, limit)); err != nil || len(chain) != limit {
		t.Fatal("valid chain at transport bound rejected")
	}
	for _, bad := range [][]byte{
		nil,
		[]byte("-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n"),
		[]byte("-----BEGIN CERTIFICATE-----\n%%%\n" + string(second)),
		[]byte("junk\n" + string(first)),
		[]byte(string(first) + "junk"),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: []byte{1}}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Headers: map[string]string{"Extra": "value"}, Bytes: []byte{1}}),
		bytes.Repeat(first, limit+1),
	} {
		if got, err := decodeSLHACMEChain(bad); err == nil || got != nil {
			t.Fatal("malformed chain accepted")
		}
	}
}

func TestACMESLHCertificateRequestLimits(t *testing.T) {
	client := &ACMEClient{dirLoc: "https://ca.example.invalid/acme/test/directory"}
	if _, err := client.GetSLHCertificateChain("https://other.example.invalid/cert", 1024); err == nil {
		t.Fatal("foreign certificate endpoint accepted")
	}
	if _, err := client.GetSLHCertificateChain("https://ca.example.invalid/cert", 0); err == nil {
		t.Fatal("zero response limit accepted")
	}
}

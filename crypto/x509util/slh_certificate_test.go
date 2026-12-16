// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package x509util

import (
	"bytes"
	"encoding/pem"
	"os"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhx509"
)

func TestNewCertificateFromSLHRequest(t *testing.T) {
	encoded, err := os.ReadFile("../slhx509/testdata/slh-dsa-sha2-128s-request.pem")
	if err != nil {
		t.Fatal(err)
	}
	block, rest := pem.Decode(encoded)
	if block == nil || len(bytes.TrimSpace(rest)) != 0 {
		t.Fatal("invalid public SLH request fixture")
	}
	request, err := slhx509.ParseRequest(block.Bytes, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	model, err := NewCertificateFromSLHRequest(request)
	if err != nil {
		t.Fatal(err)
	}
	key, ok := model.GetCertificate().PublicKey.(*slhdsa.PublicKey)
	if !ok || key == nil || !key.Equal(request.PublicKey()) {
		t.Fatal("SLH CSR signed key was lost in Step-CA template model")
	}
	if _, err := NewCertificateFromSLHRequest(nil); err == nil {
		t.Fatal("nil SLH CSR accepted")
	}
	corrupted := bytes.Clone(block.Bytes)
	corrupted[len(corrupted)-1] ^= 1
	tampered, err := slhx509.ParseRequest(corrupted, 1<<20)
	if err == nil {
		if _, err := NewCertificateFromSLHRequest(tampered); err == nil {
			t.Fatal("tampered SLH request entered template model")
		}
	}
}

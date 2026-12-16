// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package apiv1

import (
	"bytes"
	"encoding/pem"
	"errors"
	"os"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

func TestX509SLHVariantsKeepSignedDERAndRefuseOtherForms(t *testing.T) {
	certificateDER := readSLHPEMFixture(t,
		"../../../crypto/slhx509/testdata/slh-dsa-sha2-128s-self.pem")
	limits := composite.DERLimits{
		MaxBytes:    len(certificateDER),
		MaxDepth:    32,
		MaxElements: 10000,
	}
	certificate, err := ParseSLHCertificate(certificateDER, limits)
	if err != nil || !bytes.Equal(certificate.RawDER(), certificateDER) {
		t.Fatalf("SLH certificate variant refused: %v", err)
	}
	parsed, err := certificate.SLH()
	if err != nil || parsed == nil {
		t.Fatalf("SLH certificate access refused: %v", err)
	}
	if metadata, err := parsed.Metadata(); err != nil || metadata.PublicKey == nil {
		t.Fatalf("SLH subject key projection failed: %v", err)
	}
	if _, err := certificate.Classic(); !errors.Is(err, ErrX509Variant) {
		t.Fatalf("SLH certificate accessed as classic: %v", err)
	}
	if _, err := certificate.Composite(); !errors.Is(err, ErrX509Variant) {
		t.Fatalf("SLH certificate accessed as composite: %v", err)
	}
	requestDER := readSLHPEMFixture(t,
		"../../../crypto/slhx509/testdata/slh-dsa-sha2-128s-request.pem")
	limits.MaxBytes = len(requestDER)
	request, err := ParseSLHRequest(requestDER, limits)
	if err != nil || !bytes.Equal(request.RawDER(), requestDER) {
		t.Fatalf("SLH request variant refused: %v", err)
	}
	if parsed, err := request.SLH(); err != nil || parsed.PublicKey() == nil {
		t.Fatalf("SLH request PoP refused: %v", err)
	}
	if _, err := request.Classic(); !errors.Is(err, ErrX509Variant) {
		t.Fatalf("SLH request accessed as classic: %v", err)
	}
	altered := bytes.Clone(requestDER)
	altered[len(altered)-1] ^= 1
	if _, err := ParseSLHRequest(altered, limits); !errors.Is(err, ErrX509Variant) {
		t.Fatalf("altered SLH request accepted: %v", err)
	}
}

func readSLHPEMFixture(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	block, rest := pem.Decode(data)
	if block == nil || len(bytes.TrimSpace(rest)) != 0 {
		t.Fatal("invalid public PEM fixture")
	}
	return block.Bytes
}

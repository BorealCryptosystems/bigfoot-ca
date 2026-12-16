// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package ca

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	mtccert "github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

func TestClassicACMECertificateParserRefusesMTC(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	mtcTemplate := &x509.Certificate{
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		DNSNames: []string{"example.test"},
		KeyUsage: x509.KeyUsageDigitalSignature,
	}
	_, tbs, err := mtccert.BuildEntry(mtcTemplate, spki, []byte{1}, 1, 0,
		mtccert.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	mtcDER, err := mtccert.Assemble(tbs, merkle.Proof{
		Subtree: merkle.Interval{Start: 0, End: 1},
	}, mtccert.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	mtcPEM := pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE", Bytes: mtcDER,
	})
	if _, _, err := parseACMECertificatePEM(mtcPEM); err == nil ||
		!strings.Contains(err.Error(), "MTC trust policy") {
		t.Fatalf("classic ACME parser accepted MTC: %v", err)
	}
	classic := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour),
		NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
	}
	classicDER, err := x509.CreateCertificate(rand.Reader, classic, classic,
		public, private)
	if err != nil {
		t.Fatal(err)
	}
	classicPEM := pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE", Bytes: classicDER,
	})
	leaf, chain, err := parseACMECertificatePEM(classicPEM)
	if err != nil || leaf == nil || len(chain) != 0 {
		t.Fatalf("classic ACME certificate changed: %v", err)
	}
}

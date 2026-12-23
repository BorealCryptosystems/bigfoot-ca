// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

func TestACMECompositeDERPreservation(t *testing.T) {
	key, err := composite.Generate(composite.MLDSA44Ed25519)
	if err != nil {
		t.Fatal(err)
	}
	defer key.Destroy()
	pub, err := key.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	limits := composite.DERLimits{MaxBytes: composite.MaxTransportChainDERBytes, MaxDepth: 32, MaxElements: 10000}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "issuer"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageCertSign, IsCA: true, BasicConstraintsValid: true,
	}
	der, err := composite.CreateCertificate(template, nil, pub, key, limits)
	if err != nil {
		t.Fatal(err)
	}
	wire := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	leaf, rest, err := parseACMECertificatePEM(wire)
	if err != nil || len(rest) != 0 || !bytes.Equal(leaf.Raw, der) {
		t.Fatalf("ACME adapter lost signed bytes: %v", err)
	}
	parsed, err := composite.ParseCertificate(leaf.Raw, limits)
	if err != nil || parsed.VerifySignature(pub) != nil {
		t.Fatal("composite signature did not verify after decoding")
	}
	for _, bad := range [][]byte{
		bytes.Join([][]byte{wire, []byte("trailing data")}, nil),
		bytes.Join([][]byte{[]byte("junk\n"), wire}, nil),
		bytes.Join([][]byte{wire, []byte("-----BEGIN CERTIFICATE-----\ninvalid\n"), wire}, nil),
		bytes.Join([][]byte{wire, pem.EncodeToMemory(&pem.Block{Type: "OTHER", Bytes: der})}, nil),
	} {
		if crt, chain, err := parseACMECertificatePEM(bad); err == nil || crt != nil || chain != nil {
			t.Fatal("ambiguous PEM chain was truncated instead of refused")
		}
	}
}

func TestACMEDERChainCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	c := &ACMEClient{}
	if _, err := c.GetGenericCertificateChainContext(ctx, ""); !errors.Is(err, context.Canceled) {
		t.Fatalf("generic cancellation: %v", err)
	}
	if _, err := c.GetSignedCertificateChainContext(ctx, "", 1); !errors.Is(err, context.Canceled) {
		t.Fatalf("specialized cancellation: %v", err)
	}
}

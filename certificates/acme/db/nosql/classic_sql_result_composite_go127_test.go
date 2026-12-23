//go:build go1.27

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

func TestClassicSQLSignedCompositeResult(t *testing.T) {
	runClassicSQLFinalization(t, testClassicSQLSignedCompositeResult)
}

func testClassicSQLSignedCompositeResult(t *testing.T, db *DB) {
	ctx := context.Background()
	owner := registerClassicTestOwner(t, db, "ca-composite")
	for _, pairedIssuer := range []bool{true, false} {
		name := "composite-subject"
		if pairedIssuer {
			name = "composite-issuer"
		}
		t.Run(name, func(t *testing.T) {
			testSQLMixedResult(t, db, owner, pairedIssuer)
		})
	}
	orderID := seedClassicSQLReadyOrder(t, db)
	profile := composite.MLDSA44Ed25519
	limits := composite.DERLimits{
		MaxBytes: composite.MaxTransportChainDERBytes,
		MaxDepth: 32, MaxElements: 10000,
	}
	issuerKey, err := composite.Generate(profile)
	if err != nil {
		t.Fatal(err)
	}
	issuerPublic, err := issuerKey.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	rootDER, err := composite.CreateCertificate(&x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "composite issuer"},
		NotBefore:    now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign,
	}, nil, issuerPublic, issuerKey, limits)
	if err != nil {
		t.Fatal(err)
	}
	root, err := composite.ParseCertificate(rootDER, limits)
	if err != nil {
		t.Fatal(err)
	}
	rootMetadata, err := root.Metadata()
	if err != nil {
		t.Fatal(err)
	}
	subjectKey, err := composite.Generate(profile)
	if err != nil {
		t.Fatal(err)
	}
	subjectPublic, err := subjectKey.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	csrDER, err := composite.CreateCertificateRequest(&x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "example.com"},
	}, subjectKey, limits)
	if err != nil {
		t.Fatal(err)
	}
	input := classicSQLTestIntent(t, owner, orderID)
	input.CSR = acme.ClassicCompositeCSR{DER: csrDER, Profile: profile}
	input.IssuerFingerprint = sha256.Sum256(rootDER)
	digest := startClassicTestSigning(t, db, input)
	serial, ok := new(big.Int).SetString(input.Serial, 10)
	if !ok {
		t.Fatal("invalid fixture serial")
	}
	leafDER, err := composite.CreateCertificate(&x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "example.com"},
		NotBefore:    now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature,
	}, rootMetadata, subjectPublic, issuerKey, limits)
	if err != nil {
		t.Fatal(err)
	}
	result := acme.ClassicSQLSignedResult{
		OrderID: input.OrderID, AccountID: input.AccountID,
		ProvisionerID:     input.ProvisionerID,
		CSRHash:           sha256.Sum256(csrDER),
		IssuerFingerprint: input.IssuerFingerprint,
		Serial:            input.Serial, Owner: owner, IntentDigest: digest,
		ChainDER:            [][]byte{leafDER, rootDER},
		CertificateDataJSON: []byte(classicSQLTestCertificateDataJSON),
	}
	if err := db.RecordClassicSignedResult(ctx, result); err != nil {
		t.Fatal(err)
	}
	if _, err := db.GetClassicSignedResult(ctx, orderID); err != nil {
		t.Fatalf("exact composite result was not recovered: %v", err)
	}
	result.ChainDER[0] = append([]byte(nil), leafDER...)
	result.ChainDER[0][len(result.ChainDER[0])-1] ^= 1
	if err := db.RecordClassicSignedResult(ctx, result); err == nil {
		t.Fatal("corrupt composite signature was accepted")
	}
}

func testSQLMixedResult(t *testing.T, db *DB, owner ClassicSQLFinalizerOwner, pairedIssuer bool) {
	ctx := t.Context()
	orderID := seedClassicSQLReadyOrder(t, db)
	profile := composite.MLDSA44Ed25519
	limits := composite.DERLimits{
		MaxBytes: composite.MaxTransportChainDERBytes,
		MaxDepth: 32, MaxElements: 10000,
	}
	issuerKey, err := composite.Generate(profile)
	if err != nil {
		t.Fatal(err)
	}
	issuerPublic, err := issuerKey.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "composite issuer"},
		NotBefore:    now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign,
	}
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var rootDER, csrDER []byte
	request := &x509.CertificateRequest{Subject: pkix.Name{CommonName: "example.com"}}
	if pairedIssuer {
		rootDER, err = composite.CreateCertificate(template, nil, issuerPublic, issuerKey, limits)
		if err != nil {
			t.Fatal(err)
		}
		csrDER, err = x509.CreateCertificateRequest(rand.Reader, request, key)
	} else {
		rootDER, err = x509.CreateCertificate(rand.Reader, template, template, public, key)
		if err != nil {
			t.Fatal(err)
		}
		csrDER, err = composite.CreateCertificateRequest(request, issuerKey, limits)
	}
	if err != nil {
		t.Fatal(err)
	}
	input := classicSQLTestIntent(t, owner, orderID)
	input.CSR = acme.ClassicMixedCSR{DER: csrDER}
	input.IssuerFingerprint = sha256.Sum256(rootDER)
	digest := startClassicTestSigning(t, db, input)
	serial, ok := new(big.Int).SetString(input.Serial, 10)
	if !ok {
		t.Fatal("invalid fixture serial")
	}
	leafTemplate := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "example.com"},
		NotBefore:    now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature,
	}
	var leafDER []byte
	if pairedIssuer {
		leafDER, err = composite.CreateMixedCertificate(leafTemplate, rootDER, public, issuerKey, limits)
	} else {
		leafDER, err = composite.CreateCompositeSubjectCertificate(leafTemplate, rootDER, issuerPublic, key, limits)
	}
	if err != nil {
		t.Fatal(err)
	}
	result := acme.ClassicSQLSignedResult{
		OrderID: input.OrderID, AccountID: input.AccountID,
		ProvisionerID:     input.ProvisionerID,
		CSRHash:           sha256.Sum256(csrDER),
		IssuerFingerprint: input.IssuerFingerprint,
		Serial:            input.Serial, Owner: owner, IntentDigest: digest,
		ChainDER:            [][]byte{leafDER, rootDER},
		CertificateDataJSON: []byte(classicSQLTestCertificateDataJSON),
	}
	if err := db.RecordClassicSignedResult(ctx, result); err != nil {
		t.Fatal(err)
	}
	read, err := db.GetClassicSignedResult(ctx, orderID)
	if err != nil || len(read.ChainDER) != 2 || !bytes.Equal(read.ChainDER[0], leafDER) || !bytes.Equal(read.ChainDER[1], rootDER) || !bytes.Equal(read.CSR.RawDER(), csrDER) {
		t.Fatalf("wrong mixed result: %v", err)
	}
	if err := acme.ValidateClassicSQLRecoveredResult(read); err != nil {
		t.Fatal(err)
	}
	read.ChainDER[0][len(leafDER)-1] ^= 1
	if acme.ValidateClassicSQLRecoveredResult(read) == nil {
		t.Fatal("accepted modified mixed signature")
	}
	again, err := db.GetClassicSignedResult(ctx, orderID)
	if err != nil || !bytes.Equal(again.ChainDER[0], leafDER) {
		t.Fatal("mutated persistent result")
	}
}

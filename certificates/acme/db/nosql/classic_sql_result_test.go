// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
)

const classicSQLTestCertificateDataJSON = `{"provisioner":{"id":"provisioner","name":"Test CA","type":"ACME"}}`

func classicSQLSignedFixture(t *testing.T) ([]byte, *ecdsa.PrivateKey,
	[]byte, *x509.Certificate, *ecdsa.PrivateKey,
) {
	t.Helper()
	csrKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader,
		&x509.CertificateRequest{
			Subject: pkix.Name{CommonName: "example.com"},
		}, csrKey)
	if err != nil {
		t.Fatal(err)
	}
	issuerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	issuerTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test issuer"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	issuerDER, err := x509.CreateCertificate(rand.Reader,
		issuerTemplate, issuerTemplate, issuerKey.Public(), issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := x509.ParseCertificate(issuerDER)
	if err != nil {
		t.Fatal(err)
	}
	return csrDER, csrKey, issuerDER, issuer, issuerKey
}

func classicSQLLeaf(t *testing.T, serial string, publicKey any,
	issuer *x509.Certificate, issuerKey *ecdsa.PrivateKey,
) []byte {
	t.Helper()
	parsed, ok := new(big.Int).SetString(serial, 10)
	if !ok {
		t.Fatal("invalid fixture serial")
	}
	now := time.Now().UTC()
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: parsed,
		Subject:      pkix.Name{CommonName: "example.com"},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}, issuer, publicKey, issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func startClassicTestSigning(t *testing.T, db *DB, input acme.ClassicSQLFinalizationIntent) [32]byte {
	t.Helper()
	_, digest, err := db.ReserveClassicSQLFinalizationV2(t.Context(), input)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.BeginClassicSQLSigning(t.Context(), input, digest); err != nil {
		t.Fatal(err)
	}
	return digest
}

func TestClassicSQLSignedResultBindsCSRAndIssuer(t *testing.T) {
	runClassicSQLFinalization(t, testClassicSQLSignedResultBindsCSRAndIssuer)
}

func testClassicSQLSignedResultBindsCSRAndIssuer(t *testing.T, db *DB) {
	ctx := context.Background()
	owner := registerClassicTestOwner(t, db, "ca-a")
	orderID := seedClassicSQLReadyOrder(t, db)
	csrDER, csrKey, issuerDER, issuer, issuerKey := classicSQLSignedFixture(t)
	input := classicSQLTestIntent(t, owner, orderID)
	input.CSR = acme.ClassicX509CSR{DER: csrDER}
	input.IssuerFingerprint = sha256.Sum256(issuerDER)
	digest := startClassicTestSigning(t, db, input)
	leafDER := classicSQLLeaf(t, input.Serial,
		csrKey.Public(), issuer, issuerKey)
	result := acme.ClassicSQLSignedResult{
		OrderID:             input.OrderID,
		AccountID:           input.AccountID,
		ProvisionerID:       input.ProvisionerID,
		CSRHash:             sha256.Sum256(csrDER),
		IssuerFingerprint:   input.IssuerFingerprint,
		Serial:              input.Serial,
		Owner:               owner,
		IntentDigest:        digest,
		ChainDER:            [][]byte{leafDER, issuerDER},
		CertificateDataJSON: []byte(classicSQLTestCertificateDataJSON),
	}
	if err := db.RecordClassicSignedResult(ctx, result); err != nil {
		t.Fatal(err)
	}
	if err := db.RecordClassicSignedResult(ctx, result); err != nil {
		t.Fatalf("same signed result was not idempotent: %v", err)
	}
	recovered, err := db.GetClassicSignedResult(ctx, orderID)
	if err != nil || recovered.Serial != input.Serial ||
		recovered.CSRHash != result.CSRHash ||
		!bytes.Equal(recovered.CertificateDataJSON, result.CertificateDataJSON) ||
		len(recovered.ChainDER) != 2 {
		t.Fatalf("durable result was not recovered exactly: %v", err)
	}
	recovered.ChainDER[0][0] ^= 0xff
	recovered.CSR.RawDER()[0] ^= 0xff
	recovered.CertificateDataJSON[0] ^= 0xff
	again, err := db.GetClassicSignedResult(ctx, orderID)
	if err != nil || again.ChainDER[0][0] != leafDER[0] ||
		again.CSR.RawDER()[0] != csrDER[0] ||
		!bytes.Equal(again.CertificateDataJSON, result.CertificateDataJSON) {
		t.Fatalf("caller changed durable recovery buffers: %v", err)
	}
	for name, change := range map[string]func(*acme.ClassicSQLSignedResult){
		"wrong CSR hash": func(r *acme.ClassicSQLSignedResult) {
			r.CSRHash = sha256.Sum256([]byte("other"))
		},
		"wrong intent digest": func(r *acme.ClassicSQLSignedResult) {
			r.IntentDigest = sha256.Sum256([]byte("other"))
		},
		"wrong owner": func(r *acme.ClassicSQLSignedResult) {
			r.Owner.Generation++
		},
		"wrong serial": func(r *acme.ClassicSQLSignedResult) {
			r.Serial = "123"
		},
		"wrong issuer": func(r *acme.ClassicSQLSignedResult) {
			r.IssuerFingerprint = sha256.Sum256([]byte("other"))
		},
		"changed attribution": func(r *acme.ClassicSQLSignedResult) {
			r.CertificateDataJSON = []byte(`{"provisioner":{"id":"provisioner","name":"Other CA","type":"ACME"}}`)
		},
	} {
		t.Run(name, func(t *testing.T) {
			changed := result
			change(&changed)
			if err := db.RecordClassicSignedResult(ctx, changed); err == nil {
				t.Fatal("incoherent result was accepted")
			}
		})
	}
	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	substituted := result
	substituted.ChainDER = [][]byte{
		classicSQLLeaf(t, input.Serial, otherKey.Public(), issuer, issuerKey),
		issuerDER,
	}
	if err := db.RecordClassicSignedResult(ctx, substituted); err == nil {
		t.Fatal("signed leaf with a substituted CSR key was accepted")
	}
}

func TestClassicSQLSignedResultLostCommitIsReconciled(t *testing.T) {
	runClassicSQLFinalization(t, testClassicSQLSignedResultLostCommitIsReconciled)
}

func testClassicSQLSignedResultLostCommitIsReconciled(t *testing.T, db *DB) {
	ctx := context.Background()
	owner := registerClassicTestOwner(t, db, "ca-a")
	orderID := seedClassicSQLReadyOrder(t, db)
	csrDER, csrKey, issuerDER, issuer, issuerKey := classicSQLSignedFixture(t)
	input := classicSQLTestIntent(t, owner, orderID)
	input.CSR = acme.ClassicX509CSR{DER: csrDER}
	input.IssuerFingerprint = sha256.Sum256(issuerDER)
	digest := startClassicTestSigning(t, db, input)
	result := acme.ClassicSQLSignedResult{
		OrderID:           input.OrderID,
		AccountID:         input.AccountID,
		ProvisionerID:     input.ProvisionerID,
		CSRHash:           sha256.Sum256(csrDER),
		IssuerFingerprint: input.IssuerFingerprint,
		Serial:            input.Serial,
		Owner:             owner,
		IntentDigest:      digest,
		ChainDER: [][]byte{
			classicSQLLeaf(t, input.Serial,
				csrKey.Public(), issuer, issuerKey),
			issuerDER,
		},
		CertificateDataJSON: []byte(classicSQLTestCertificateDataJSON),
	}
	underlying := db.db
	defer func() { db.db = underlying }()
	db.db = &classicBarrierCommitLost{DB: underlying}
	if err := db.RecordClassicSignedResult(ctx, result); err != nil {
		t.Fatalf("exact committed result was not reconciled: %v", err)
	}
	db.db = underlying
	if _, _, err := db.readClassicSQLResult(orderID); err != nil {
		t.Fatalf("signed result was not durable: %v", err)
	}
}

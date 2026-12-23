//go:build go1.27

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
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

// Each fixture has two mixed links, with distinct keys for all three
// certificates. Validation of the durable result and trust in the anchor are
// deliberately separate assertions.
func TestClassicSQLMixedThreeCertificateChain(t *testing.T) {
	runClassicSQLFinalization(t, func(t *testing.T, db *DB) {
		owner := registerClassicTestOwner(t, db, "ca-mixed-chain")
		for _, profile := range composite.Profiles() {
			if !profile.Available() {
				continue
			}
			name, err := profile.Name()
			if err != nil {
				t.Fatal(err)
			}
			t.Run(name+"/composite-issuer", func(t *testing.T) { testSQLMixedChain(t, db, owner, profile, true) })
			t.Run(name+"/composite-subject", func(t *testing.T) { testSQLMixedChain(t, db, owner, profile, false) })
		}
	})
}

func testSQLMixedChain(t *testing.T, db *DB, owner ClassicSQLFinalizerOwner, profile composite.Profile, pairedIssuer bool) {
	limits := composite.DERLimits{MaxBytes: composite.MaxTransportChainDERBytes, MaxDepth: 32, MaxElements: 10000}
	now := time.Now().UTC().Truncate(time.Second)
	ca := func(serial int64, name string) *x509.Certificate {
		return &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: name},
			NotBefore:    now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
			IsCA: true, BasicConstraintsValid: true,
			KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		}
	}
	root, issuer := ca(1, "SQL root"), ca(2, "SQL issuer")
	pair, err := composite.Generate(profile)
	if err != nil {
		t.Fatal(err)
	}
	defer pair.Destroy()
	pairPublic, err := pair.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	request := &x509.CertificateRequest{Subject: pkix.Name{CommonName: "example.com"}}
	var rootDER, issuerDER, csrDER []byte
	makeRoot := func() ([]byte, ed25519.PrivateKey, *composite.PrivateKey) {
		if pairedIssuer {
			pub, signer, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { clear(signer) })
			der, err := x509.CreateCertificate(rand.Reader, root, root, pub, signer)
			if err != nil {
				t.Fatal(err)
			}
			return der, signer, nil
		}
		signer, err := composite.Generate(composite.MLDSA44Ed25519)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(signer.Destroy)
		pub, err := signer.PublicKey()
		if err != nil {
			t.Fatal(err)
		}
		der, err := composite.CreateCertificate(root, nil, pub, signer, limits)
		if err != nil {
			t.Fatal(err)
		}
		return der, nil, signer
	}
	rootDER, edRoot, pairedRoot := makeRoot()
	foreignRoot, _, _ := makeRoot()
	if pairedIssuer {
		issuerDER, err = composite.CreateCompositeSubjectCertificate(issuer, rootDER, pairPublic, edRoot, limits)
		if err != nil {
			t.Fatal(err)
		}
		csrDER, err = x509.CreateCertificateRequest(rand.Reader, request, key)
	} else {
		issuerDER, err = composite.CreateMixedCertificate(issuer, rootDER, public, pairedRoot, limits)
		if err != nil {
			t.Fatal(err)
		}
		csrDER, err = composite.CreateCertificateRequest(request, pair, limits)
	}
	if err != nil {
		t.Fatal(err)
	}
	orderID := seedClassicSQLReadyOrder(t, db)
	input := classicSQLTestIntent(t, owner, orderID)
	input.CSR = acme.ClassicMixedCSR{DER: csrDER}
	input.IssuerFingerprint = sha256.Sum256(issuerDER)
	digest := startClassicTestSigning(t, db, input)
	serial, ok := new(big.Int).SetString(input.Serial, 10)
	if !ok {
		t.Fatal("invalid serial")
	}
	leaf := &x509.Certificate{
		SerialNumber: serial, Subject: request.Subject, DNSNames: []string{"example.com"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(30 * time.Minute),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	var leafDER []byte
	if pairedIssuer {
		leafDER, err = composite.CreateMixedCertificate(leaf, issuerDER, public, pair, limits)
	} else {
		leafDER, err = composite.CreateCompositeSubjectCertificate(leaf, issuerDER, pairPublic, key, limits)
	}
	if err != nil {
		t.Fatal(err)
	}
	result := acme.ClassicSQLSignedResult{
		OrderID: orderID, AccountID: input.AccountID, ProvisionerID: input.ProvisionerID,
		CSRHash: sha256.Sum256(csrDER), IssuerFingerprint: input.IssuerFingerprint,
		Serial: input.Serial, Owner: owner, IntentDigest: digest,
		ChainDER:            [][]byte{leafDER, issuerDER, rootDER},
		CertificateDataJSON: []byte(classicSQLTestCertificateDataJSON),
	}
	corrupt := func(der []byte) []byte {
		altered := bytes.Clone(der)
		cert, err := x509.ParseCertificate(altered)
		if err != nil || len(cert.Signature) < 2 {
			t.Fatalf("unusable signature: %v", err)
		}
		altered[len(altered)-len(cert.Signature)/2] ^= 1
		if _, err := x509.ParseCertificate(altered); err != nil {
			t.Fatal("damaged outer DER instead of signature")
		}
		return altered
	}
	badLeaf, badIssuer := corrupt(leafDER), corrupt(issuerDER)
	if composite.CheckMixedIssuer(leafDER, badIssuer, limits) != nil ||
		composite.CheckMixedIssuer(badIssuer, rootDER, limits) == nil ||
		composite.CheckMixedIssuer(badLeaf, issuerDER, limits) == nil ||
		composite.CheckMixedIssuer(issuerDER, foreignRoot, limits) == nil {
		t.Fatal("negative fixtures do not isolate the expected broken links")
	}
	invalidChains := [][][]byte{
		{badLeaf, issuerDER, rootDER},
		{leafDER, badIssuer, rootDER},
		{leafDER, issuerDER, foreignRoot},
	}
	for i, chain := range invalidChains {
		candidate := result
		candidate.ChainDER = chain
		if db.RecordClassicSignedResult(t.Context(), candidate) == nil {
			t.Fatalf("persisted invalid chain %d", i)
		}
	}
	if err := db.RecordClassicSignedResult(t.Context(), result); err != nil {
		t.Fatal(err)
	}
	read := func() acme.ClassicSQLRecoveredResult {
		got, err := db.GetClassicSignedResult(t.Context(), orderID)
		if err != nil || len(got.ChainDER) != 3 || acme.ValidateClassicSQLRecoveredResult(got) != nil ||
			!bytes.Equal(got.CSR.RawDER(), csrDER) {
			t.Fatalf("missing mixed receipt or CSR: %v", err)
		}
		for i, expected := range result.ChainDER {
			if !bytes.Equal(got.ChainDER[i], expected) {
				t.Fatalf("persisted certificate %d differs", i)
			}
		}
		return got
	}
	recovered := read()
	opts := composite.ChainOptions{Time: now, Purpose: x509.ExtKeyUsageServerAuth, DERLimits: limits,
		MaxCertificates: 3, MaxCRLs: 1, MaxPolicyWork: 10000, MaxNameWork: 10000}
	path := [][]byte{recovered.ChainDER[1], recovered.ChainDER[0]}
	if _, err := composite.VerifyMixedChainWithoutRevocation(rootDER, path, opts); err != nil {
		t.Fatal(err)
	}
	if _, err := composite.VerifyMixedChainWithoutRevocation(foreignRoot, path, opts); err == nil {
		t.Fatal("wrong pinned root accepted")
	}
	for i, chain := range invalidChains {
		candidate := recovered
		candidate.ChainDER = chain
		// Also exercise the signature checks independently of the issuer pin.
		candidate.IssuerFingerprint = sha256.Sum256(chain[1])
		if acme.ValidateClassicSQLRecoveredResult(candidate) == nil {
			t.Fatalf("recovered invalid link %d", i)
		}
	}
	clear(recovered.ChainDER[1])
	read()
}

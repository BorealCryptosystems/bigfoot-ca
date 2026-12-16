// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

func TestSLHProofV1StoredPathRevalidatesHistoricalChain(t *testing.T) {
	profile := slhdsa.Profiles()[0]
	rootKey, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	oldKey, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	newKey, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	retiredKey, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	limits := composite.DERLimits{MaxBytes: 1 << 20, MaxDepth: 32, MaxElements: 10000}
	now := time.Now().UTC()
	caTemplate := func(serial int64, name string) *x509.Certificate {
		return &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: name},
			NotBefore:    now.Add(-6 * time.Hour), NotAfter: now.Add(time.Hour),
			IsCA: true, BasicConstraintsValid: true,
			KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		}
	}
	root, err := composite.CreateSLHCertificateFromIssuer(
		caTemplate(1, "current root"), nil,
		rootKey.PublicKey(), rootKey, limits)
	if err != nil {
		t.Fatal(err)
	}
	retiredRoot, err := composite.CreateSLHCertificateFromIssuer(
		caTemplate(2, "other root"), nil,
		retiredKey.PublicKey(), retiredKey, limits)
	if err != nil {
		t.Fatal(err)
	}
	oldIssuer, err := composite.CreateSLHCertificateFromIssuer(
		caTemplate(3, "old issuer"), root,
		oldKey.PublicKey(), rootKey, limits)
	if err != nil {
		t.Fatal(err)
	}
	newIssuer, err := composite.CreateSLHCertificateFromIssuer(
		caTemplate(4, "active issuer"), root,
		newKey.PublicKey(), rootKey, limits)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(oldIssuer, newIssuer) {
		t.Fatal("fixture did not rotate issuer")
	}
	_, subjectKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := composite.CreateSLHCertificateFromIssuer(&x509.Certificate{
		SerialNumber: big.NewInt(5), Subject: pkix.Name{CommonName: "leaf"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, oldIssuer, subjectKey.Public(), oldKey, limits)
	if err != nil {
		t.Fatal(err)
	}
	policy := (&config.Config{}).EffectiveSLHProofPolicy()
	options := composite.ChainOptions{
		Time: now, Purpose: x509.ExtKeyUsageClientAuth,
		DERLimits: limits, MaxCertificates: policy.MaxCertificates + 1,
		MaxCRLs: 1, MaxPolicyWork: 10000, MaxNameWork: 10000,
	}
	record := &db.SLHProofCertificateRecord{
		LeafDER: leaf,
		Chains: []db.SLHProofIssuerChain{{
			IssuerDER:     [][]byte{oldIssuer, root},
			ProvisionerID: "issuance-provisioner",
			Origin:        db.SLHProofLocalCertificate,
		}},
	}
	anchors := slhProofV1Anchors{local: [][]byte{root}}
	result, err := validateSLHProofV1StoredPath(record, anchors,
		policy, options)
	if err != nil || result.leaf == nil ||
		result.provisionerID != "issuance-provisioner" ||
		!bytes.Equal(result.leaf.Raw, leaf) {
		t.Fatalf("old issuer refused after new issuer activation: %v", err)
	}
	anchors.local = [][]byte{retiredRoot}
	if _, err := validateSLHProofV1StoredPath(record, anchors,
		policy, options); err == nil {
		t.Fatal("old chain accepted after removing its trust anchor")
	}
	anchors.local = [][]byte{root}
	options.Purpose = x509.ExtKeyUsageServerAuth
	if _, err := validateSLHProofV1StoredPath(record, anchors,
		policy, options); err == nil {
		t.Fatal("chain accepted for an incompatible purpose")
	}
	options.Purpose = x509.ExtKeyUsageAny
	if _, err := validateSLHProofV1StoredPath(record, anchors,
		policy, options); err == nil {
		t.Fatal("absent route purpose accepted")
	}
	options.Purpose = x509.ExtKeyUsageClientAuth
	record.Chains = append(record.Chains, db.SLHProofIssuerChain{
		IssuerDER: [][]byte{nil}, Origin: db.SLHProofLocalCertificate,
		ProvisionerID: "issuance-provisioner",
	})
	if _, err := validateSLHProofV1StoredPath(record, anchors,
		policy, options); err == nil {
		t.Fatal("malformed variant ignored behind a valid path")
	}
	record.Chains = record.Chains[:1]
	record.Chains = append(record.Chains, db.SLHProofIssuerChain{
		IssuerDER:     [][]byte{oldIssuer, root},
		Origin:        db.SLHProofExternalCertificate,
		ProvisionerID: "other-provisioner",
	})
	anchors.external = map[string][][]byte{
		"other-provisioner": {root},
	}
	if _, err := validateSLHProofV1StoredPath(record, anchors,
		policy, options); err == nil {
		t.Fatal("two valid authorization contexts accepted")
	}

	// The active issuer has rotated, and the old issuer has now expired.
	// Renewal can validate an old leaf at its last valid instant while the
	// currently configured root remains the anchor.
	expiredIssuerTemplate := caTemplate(7, "expired old issuer")
	expiredIssuerTemplate.NotAfter = now.Add(-time.Hour)
	expiredIssuer, err := composite.CreateSLHCertificateFromIssuer(
		expiredIssuerTemplate, root, oldKey.PublicKey(), rootKey, limits)
	if err != nil {
		t.Fatal(err)
	}
	expiredLeafTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(8), Subject: pkix.Name{CommonName: "old leaf"},
		NotBefore: now.Add(-4 * time.Hour), NotAfter: now.Add(-2 * time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	expiredLeaf, err := composite.CreateSLHCertificateFromIssuer(
		expiredLeafTemplate, expiredIssuer, subjectKey.Public(), oldKey, limits)
	if err != nil {
		t.Fatal(err)
	}
	oldRecord := &db.SLHProofCertificateRecord{
		LeafDER: expiredLeaf,
		Chains: []db.SLHProofIssuerChain{{
			IssuerDER: [][]byte{expiredIssuer, root},
			Origin:    db.SLHProofLocalCertificate,
		}},
	}
	anchors.external = nil
	parsedExpiredLeaf, err := x509.ParseCertificate(expiredLeaf)
	if err != nil {
		t.Fatal(err)
	}
	options.Time = parsedExpiredLeaf.NotAfter.Add(-time.Nanosecond)
	if _, err := validateSLHProofV1StoredPath(oldRecord, anchors,
		policy, options); err != nil {
		t.Fatalf("historical issuer refused at old leaf validity: %v", err)
	}
	options.Time = now
	if _, err := validateSLHProofV1StoredPath(oldRecord, anchors,
		policy, options); err == nil {
		t.Fatal("expired historical chain accepted at current time")
	}
}

func TestSLHProofV1StoredPathAcceptsExternalClassicalChain(t *testing.T) {
	rootPublic, rootKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	rootTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "X5C root"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	root, err := x509.CreateCertificate(rand.Reader, rootTemplate,
		rootTemplate, rootPublic, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	parsedRoot, err := x509.ParseCertificate(root)
	if err != nil {
		t.Fatal(err)
	}
	leafPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "X5C leaf"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, parsedRoot, leafPublic, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	record := &db.SLHProofCertificateRecord{
		LeafDER: leaf,
		Chains: []db.SLHProofIssuerChain{{
			IssuerDER:     [][]byte{root},
			Origin:        db.SLHProofExternalCertificate,
			ProvisionerID: "x5c-provider",
		}},
	}
	policy := (&config.Config{}).EffectiveSLHProofPolicy()
	options := composite.ChainOptions{
		Time: now, Purpose: x509.ExtKeyUsageClientAuth,
		DERLimits: composite.DERLimits{
			MaxBytes: 1 << 20, MaxDepth: 32, MaxElements: 10000,
		},
		MaxCertificates: policy.MaxCertificates + 1,
		MaxCRLs:         1, MaxPolicyWork: 10000, MaxNameWork: 10000,
	}
	anchors := slhProofV1Anchors{external: map[string][][]byte{
		"x5c-provider": {root},
	}}
	result, err := validateSLHProofV1StoredPath(record, anchors,
		policy, options)
	if err != nil || result.leaf == nil || !bytes.Equal(result.leaf.Raw, leaf) ||
		result.provisionerID != "x5c-provider" {
		t.Fatalf("trusted external classical path refused: %v", err)
	}
	parasitePublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	parasite, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(6), Subject: pkix.Name{CommonName: "unused issuer"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign,
	}, parsedRoot, parasitePublic, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	record.Chains[0].IssuerDER = [][]byte{parasite, root}
	if _, err := validateSLHProofV1StoredPath(record, anchors,
		policy, options); err == nil {
		t.Fatal("unused classical intermediate accepted as exact path")
	}
	profile := slhdsa.Profiles()[0]
	otherKey, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	slhSubstitute, err := composite.CreateSLHCertificateFromIssuer(&x509.Certificate{
		SerialNumber: big.NewInt(3), Subject: rootTemplate.Subject,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign,
	}, nil, otherKey.PublicKey(), otherKey, options.DERLimits)
	if err != nil {
		t.Fatal(err)
	}
	record.Chains[0].IssuerDER = [][]byte{slhSubstitute}
	if _, err := validateSLHProofV1StoredPath(record, anchors,
		policy, options); err == nil {
		t.Fatal("SLH issuer substituted into classical path")
	}
}

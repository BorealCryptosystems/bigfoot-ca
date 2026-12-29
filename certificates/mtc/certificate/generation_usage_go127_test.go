// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package certificate

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

func TestGenerationTrustedIntervalPrecedesCosignatures(t *testing.T) {
	der, trust, entry, _ := testSignedStandalone(t)
	policy := GenericTrust{
		AuthorityID: "test.example", PolicyVersion: 1, ExpiresAt: trust.Now.Add(2 * time.Hour),
		Certificate: trust, MinimumValid: 2,
		Cosigners: []PolicyCosigner{
			{ID: trust.CAID, Role: "issuer", Algorithm: "ML-DSA-44", Public: trust.CAPublic, Required: true},
			{ID: trust.MirrorID, Role: "mirror", Algorithm: "ML-DSA-44", Public: trust.MirrorPublic, Required: true},
		},
	}
	policy.Certificate.MirrorID, policy.Certificate.MirrorPublic = nil, nil
	parsed, err := parse(der, trust.Limits)
	if err != nil {
		t.Fatal(err)
	}
	relative, err := Assemble(parsed.Certificate.RawTBSCertificate, merkle.Proof{Subtree: parsed.Proof.Subtree}, trust.Limits)
	if err != nil {
		t.Fatal(err)
	}
	root := merkle.LeafHash(entry)
	policy.Landmarks = []GenericLandmark{{Number: 1, Size: 1, ExpiresAt: trust.Now.Add(time.Hour).Unix(),
		Subtrees: []GenericTrustedSubtree{{Start: 0, End: 1, Hash: root[:]}}}}
	if _, err := VerifyStandaloneWithPolicy(relative, policy); err != nil {
		t.Fatal("matching retained interval required certificate signatures", err)
	}
	root[0] ^= 1
	if _, err := VerifyStandaloneWithPolicy(der, policy); err == nil {
		t.Fatal("valid cosignatures hid a conflicting trusted root")
	}
	policy.Landmarks[0].ExpiresAt = trust.Now.Unix()
	if _, err := VerifyStandaloneWithPolicy(der, policy); err != nil {
		t.Fatal("expired retained root prevented normal signature verification", err)
	}
	if _, err := VerifyStandaloneWithPolicy(relative, policy); err == nil {
		t.Fatal("expired retained root authorized an unsigned proof")
	}
	root[0] ^= 1
	policy.Landmarks[0].ExpiresAt = trust.Now.Add(time.Hour).Unix()
	policy.Certificate.MaxRevokedRanges = 1
	policy.Certificate.RevokedRanges = []SerialRange{{Start: parsed.Certificate.SerialNumber,
		End: new(big.Int).Add(parsed.Certificate.SerialNumber, big.NewInt(1))}}
	if _, err := VerifyStandaloneWithPolicy(relative, policy); err == nil {
		t.Fatal("retained root bypassed revocation")
	}
	policy.Certificate.RevokedRanges = nil
	policy.Certificate.Now = trust.Now.Add(90 * time.Minute)
	if _, err := VerifyStandaloneWithPolicy(der, policy); err == nil {
		t.Fatal("cosignatures bypassed leaf expiry")
	}
	if _, err := VerifyStandaloneForLifecycleWithPolicy(der, policy); err != nil {
		t.Fatal("lifecycle did not defer leaf expiry alone", err)
	}
}

func TestGenerationCRLConfiguredIssuer(t *testing.T) {
	der, trust, _, ca := testSignedStandalone(t)
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rootTemplate := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "root"},
		NotBefore: trust.Now.Add(-time.Hour), NotAfter: trust.Now.Add(30 * time.Minute),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTemplate, rootTemplate, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}
	name, err := IssuerName(trust.CAID)
	if err != nil {
		t.Fatal(err)
	}
	capability, err := EncodeMTCACapability(1, 8)
	if err != nil {
		t.Fatal(err)
	}
	caTemplate := &x509.Certificate{SerialNumber: big.NewInt(2), RawSubject: name,
		NotBefore: trust.Now.Add(-time.Hour), NotAfter: trust.Now.Add(2 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, SubjectKeyId: []byte{1, 2, 3},
		KeyUsage:        x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		ExtraExtensions: []pkix.Extension{{Id: mtc.CertificationAuthoritySHA256OID(), Critical: true, Value: capability}}}
	trust.CACertificateDER, err = x509.CreateCertificate(rand.Reader, caTemplate, root, ca.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := x509.ParseCertificate(trust.CACertificateDER)
	if err != nil {
		t.Fatal(err)
	}
	trust.Mode, trust.Revocation = TrustPKIX, RevocationCRLRequired
	trust.Roots = x509.NewCertPool()
	trust.Roots.AddCert(root)
	trust.MaxChainBytes, trust.MaxChainCertificates = 256<<10, 3
	trust.MaxNameWork, trust.MaxPolicyWork = 10000, 10000
	trust.MaxCRLBytes, trust.MaxCRLEntries = 1<<20, 10
	makeCRL := func(next time.Time, issuer *x509.Certificate) []byte {
		t.Helper()
		value, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(1),
			ThisUpdate: trust.Now.Add(-time.Minute), NextUpdate: next}, issuer, ca)
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	trust.CRLDER = makeCRL(trust.Now.Add(time.Hour), issuer)
	if _, err := InspectCurrentCRL(trust); err != nil {
		t.Fatal("configured issuer", err)
	}
	if _, err := VerifyStandalone(der, trust); err != nil {
		t.Fatal("real MTC PKIX path and CRL", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	for _, lifecycle := range []bool{false, true} {
		start, end, err := VerificationTimeWindow(leaf, trust, lifecycle)
		if err != nil || !end.Equal(root.NotAfter) || start.After(trust.Now) {
			t.Fatal("selected path expiry not bound", start, end, err)
		}
	}
	missingRoots := trust
	missingRoots.Roots = nil
	if _, _, err := VerificationTimeWindow(leaf, missingRoots, false); err == nil {
		t.Fatal("implicit roots accepted")
	}
	expiredPath := trust
	expiredPath.Now = root.NotAfter.Add(time.Second)
	if _, _, err := VerificationTimeWindow(leaf, expiredPath, true); err == nil {
		t.Fatal("lifecycle ignored root expiry")
	}
	if _, _, err := VerificationTimeWindow(nil, trust, false); err == nil {
		t.Fatal("nil leaf accepted")
	}
	trust.CRLDER = makeCRL(trust.Now.Add(3*time.Hour), issuer)
	if _, err := InspectCurrentCRL(trust); err == nil {
		t.Fatal("CRL outlived issuing CA")
	}
	trust.CRLDER, err = x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: big.NewInt(2), ThisUpdate: trust.Now.Add(-time.Minute), NextUpdate: trust.Now.Add(time.Hour),
		ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 35}, Value: []byte{0x30, 0x00}}},
	}, issuer, ca)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := InspectCurrentCRL(trust); err == nil {
		t.Fatal("CRL without authority key identifier accepted")
	}
	wrong := *issuer
	wrong.SubjectKeyId = []byte{4, 5, 6}
	trust.CRLDER = makeCRL(trust.Now.Add(time.Hour), &wrong)
	if _, err := InspectCurrentCRL(trust); err == nil {
		t.Fatal("foreign authority key identifier accepted")
	}
}

func TestGenerationCRLInspection(t *testing.T) {
	_, trust, _, ca := testSignedStandalone(t)
	trust.Revocation = RevocationCRLRequired
	trust.MaxCRLBytes, trust.MaxCRLEntries = 1<<20, 10
	name, err := IssuerName(trust.CAID)
	if err != nil {
		t.Fatal(err)
	}
	issuer := &x509.Certificate{RawSubject: name, SubjectKeyId: trust.CAID, KeyUsage: x509.KeyUsageCRLSign}
	create := func(number *big.Int, next time.Time) []byte {
		t.Helper()
		der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: number,
			ThisUpdate: trust.Now.Add(-time.Hour), NextUpdate: next}, issuer, ca)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	trust.CRLDER = create(big.NewInt(7), trust.Now.Add(time.Hour))
	status, err := InspectCurrentCRL(trust)
	if err != nil || status.Number != 7 || !status.NextUpdate.Equal(trust.Now.Add(time.Hour)) {
		t.Fatal("signed current CRL", status, err)
	}
	trust.CRLDER = create(new(big.Int).Lsh(big.NewInt(1), 63), trust.Now.Add(time.Hour))
	if _, err := InspectCurrentCRL(trust); err == nil {
		t.Fatal("unrepresentable CRL counter accepted")
	}
	trust.CRLDER = create(big.NewInt(8), trust.Now)
	if _, err := InspectCurrentCRL(trust); err == nil {
		t.Fatal("expired CRL accepted")
	}
	trust.CRLDER = create(big.NewInt(8), trust.Now.Add(time.Hour))
	trust.CRLDER[len(trust.CRLDER)-1] ^= 1
	if _, err := InspectCurrentCRL(trust); err == nil {
		t.Fatal("invalid CRL signature accepted")
	}
	trust.CRLDER = create(big.NewInt(8), trust.Now.Add(time.Hour))
	trust.MaxCRLBytes = len(trust.CRLDER) - 1
	if _, err := InspectCurrentCRL(trust); err == nil {
		t.Fatal("oversized CRL accepted")
	}
}

func TestVerificationTimeWindowDirectKey(t *testing.T) {
	der, trust, _, _ := testSignedStandalone(t)
	leaf, err := VerifyStandalone(der, trust)
	if err != nil {
		t.Fatal(err)
	}
	start, end, err := VerificationTimeWindow(leaf, trust, false)
	if err != nil || !start.Equal(leaf.NotBefore) || !end.Equal(leaf.NotAfter) {
		t.Fatal(start, end, err)
	}
	trust.Now = leaf.NotAfter.Add(time.Second)
	if _, _, err := VerificationTimeWindow(leaf, trust, false); err == nil {
		t.Fatal("expired leaf accepted")
	}
	start, end, err = VerificationTimeWindow(leaf, trust, true)
	if err != nil || !start.Equal(leaf.NotBefore) || !end.IsZero() {
		t.Fatal("lifecycle expiry contract", start, end, err)
	}
	trust.Now = leaf.NotBefore.Add(-time.Second)
	if _, _, err := VerificationTimeWindow(leaf, trust, true); err == nil {
		t.Fatal("future leaf accepted")
	}
}

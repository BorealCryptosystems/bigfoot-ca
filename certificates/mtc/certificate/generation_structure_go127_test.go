// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package certificate

import (
	"crypto/rand"
	"crypto/x509"
	"math/big"
	"testing"
	"time"
)

func TestGenerationPolicyStructureDoesNotAuthorizeUse(t *testing.T) {
	der, trust, _, caKey := testSignedStandalone(t)
	policy := GenericTrust{
		AuthorityID:   "generation.example.test",
		PolicyVersion: 1,
		ExpiresAt:     trust.Now.Add(time.Hour),
		Certificate:   trust,
		MinimumValid:  2,
		Cosigners: []PolicyCosigner{
			{ID: trust.CAID, Role: "issuer", Algorithm: "ML-DSA-44", Public: trust.CAPublic, Required: true},
			{ID: trust.MirrorID, Role: "mirror", Algorithm: "ML-DSA-44", Public: trust.MirrorPublic, Required: true},
		},
	}
	policy.Certificate.MirrorID = nil
	policy.Certificate.MirrorPublic = nil
	policy.Certificate.Revocation = RevocationCRLRequired
	policy.Certificate.MaxCRLBytes = 1 << 20
	policy.Certificate.MaxCRLEntries = 100
	if err := policy.ValidateStructure(); err != nil {
		t.Fatal("structure incorrectly required a current CRL", err)
	}
	assertRefused := func(value GenericTrust) {
		t.Helper()
		if err := value.Validate(); err == nil {
			t.Fatal("usage accepted without current status")
		}
		if _, err := VerifyStandaloneWithPolicy(der, value); err == nil {
			t.Fatal("standalone verification bypassed status")
		}
		if _, err := VerifyStandaloneForLifecycleWithPolicy(der, value); err == nil {
			t.Fatal("lifecycle verification bypassed status")
		}
		if _, err := value.CheckpointTrust(trust.MirrorID); err == nil {
			t.Fatal("existing checkpoint consumer bypassed status")
		}
	}
	assertRefused(policy)
	expired := policy
	expired.ExpiresAt = trust.Now.Add(-time.Second)
	if err := expired.ValidateStructure(); err != nil {
		t.Fatal("expired metadata cannot be inspected", err)
	}
	assertRefused(expired)

	issuerName, err := IssuerName(trust.CAID)
	if err != nil {
		t.Fatal(err)
	}
	issuer := &x509.Certificate{
		RawSubject:            issuerName,
		SubjectKeyId:          trust.CAID,
		KeyUsage:              x509.KeyUsageCRLSign | x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	makeCRL := func(nextUpdate time.Time) []byte {
		t.Helper()
		data, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
			Number:     big.NewInt(9),
			ThisUpdate: trust.Now.Add(-time.Hour),
			NextUpdate: nextUpdate,
		}, issuer, caKey)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	policy.Certificate.CRLDER = makeCRL(trust.Now.Add(-time.Minute))
	if err := policy.ValidateStructure(); err != nil {
		t.Fatal("stale usage data prevented structural inspection", err)
	}
	assertRefused(policy)
	policy.Certificate.CRLDER = makeCRL(trust.Now.Add(time.Hour))
	if err := policy.Validate(); err != nil {
		t.Fatal("current genuine CRL refused", err)
	}
	if _, err := VerifyStandaloneWithPolicy(der, policy); err != nil {
		t.Fatal("real cosigned certificate with fresh status refused", err)
	}
	policy.Certificate.Revocation = RevocationByPolicyNotRequired
	policy.Certificate.CRLDER = nil
	policy.Certificate.MaxCRLBytes = 0
	policy.Certificate.MaxCRLEntries = 0
	policy.Certificate.MaxRevokedRanges = 1
	serial := uint64(1 << 48)
	policy.Certificate.RevokedRanges = []SerialRange{{
		Start: new(big.Int).SetUint64(serial),
		End:   new(big.Int).SetUint64(serial + 1),
	}}
	if err := policy.ValidateStructure(); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyStandaloneWithPolicy(der, policy); err == nil {
		t.Fatal("not-required removed a persistent revocation range")
	}
	policy.Certificate.RevokedRanges = nil
	policy.Cosigners[1].Required = false
	policy.MinimumValid = 1
	policy.Cosigners[0].Algorithm = "unrecognized"
	if err := policy.ValidateStructure(); err == nil {
		t.Fatal("structure omitted cryptographic parameter validation")
	}
}

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package truststate

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"math/big"
	"testing"
	"time"
)

func TestGenerationPublicationRequiresLocalProofs(t *testing.T) {
	document, logEvidence, _, now := generationEvidenceFixture(t)
	logEvidence.PreviousConsistency = nil
	document.Distribution = "trusted-update"
	document.Validation = GenerationValidation{Mode: "delegated", Origin: "https://update.example.test", Role: "subtree-validation-authority"}
	pair := openGenerationTestPair(t, "bbolt")
	store, err := OpenGenerationForUpdate(t.Context(), pair.configuration.db, pair.anchor.db, document.Instance, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"update.example.test"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	payload, approval, evidence := localGenerationInput(t, document, []GenerationLogEvidence{logEvidence}, now)
	approval.ServiceSPKI = sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	withoutRoots := logEvidence
	withoutRoots.Subtrees = nil
	_, _, incomplete := localGenerationInput(t, document, []GenerationLogEvidence{withoutRoots}, now)
	if _, err := store.PrepareGenerationForPublication(t.Context(), payload, approval, incomplete, der, now); err == nil {
		t.Fatal("publisher delegated its own subtree validation")
	}
	bad := approval
	bad.ServiceSPKI[0] ^= 1
	if _, err := store.PrepareGenerationForPublication(t.Context(), payload, bad, evidence, der, now); err == nil {
		t.Fatal("unapproved publication identity")
	}
	prepared, err := store.PrepareGenerationForPublication(t.Context(), payload, approval, evidence, der, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.ApplyGeneration(t.Context(), prepared, now); err != nil {
		t.Fatal(err)
	}
	wire, err := store.PublicationSnapshot(t.Context(), approval.Validation.Origin, approval.ServiceSPKI, now)
	if err != nil || wire.Digest != approval.Digest {
		t.Fatal("validated publication unavailable", err)
	}
	if _, err := store.PublicationSnapshot(t.Context(), approval.Validation.Origin, bad.ServiceSPKI, now); err == nil {
		t.Fatal("publication under changed service key")
	}
	if _, err := store.PublicationSnapshot(t.Context(), "https://other.example.test", approval.ServiceSPKI, now); err == nil {
		t.Fatal("publication under changed origin")
	}
}

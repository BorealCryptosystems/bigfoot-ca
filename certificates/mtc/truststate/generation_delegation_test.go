// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package truststate

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"github.com/stretchr/testify/require"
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

func TestGenerationReadBetweenCommits(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			exerciseGenerationReadBoundaries(t, openGenerationTestPair(t, driver))
		})
	}

	f := newGenerationUsageFixtureAt(t, time.Now().UTC().Truncate(time.Second))
	document, logEvidence, now := f.document, f.evidence, f.now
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
	// Expose the real interval between the two commits. A reader can wait
	// for the writer, but it must not finish the second write itself.
	for _, name := range []string{"read", "inspect", "publish"} {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			before, err := store.pair.capture(ctx)
			require.NoError(t, err)
			current, err := before.current()
			require.NoError(t, err)
			current.security.Heads[0].Size++
			current.security.Heads[0].Root[0]++
			a, err := store.pair.anchor.encodeComplete(current.security, current.policy.Payload)
			require.NoError(t, err)
			b, err := store.pair.configuration.encodeComplete(current.security, current.policy.Payload)
			require.NoError(t, err)
			require.NoError(t, store.pair.anchor.publish(ctx, before.anchor, a))
			partial, err := store.pair.capture(ctx)
			require.NoError(t, err)
			_, err = partial.current()
			require.ErrorIs(t, err, ErrGenerationHeadMismatch)
			// Commit after the reader captured the old configuration but
			// before it finishes reading the new anchor. Inspection first
			// captures both domains to open the handles, then reads the pair.
			publishAt := 1
			if name == "inspect" {
				publishAt++
			}
			observations := 0
			reader := *store
			reader.pair.anchor.db = &captureInterleavingDB{generationDatabase: store.pair.anchor.db, beforeFirstPage: func() {
				observations++
				if observations == publishAt {
					require.NoError(t, store.pair.configuration.publish(ctx, before.configuration, b))
				}
			}}
			switch name {
			case "read":
				_, err = reader.ReadGeneration(ctx, now)
			case "inspect":
				_, err = OpenGenerationForInspection(ctx, reader.pair.configuration.db, reader.pair.anchor.db, document.Instance, 1<<20)
			case "publish":
				_, err = reader.PublicationSnapshot(ctx, approval.Validation.Origin, approval.ServiceSPKI, now)
			}
			require.NoError(t, err)
			require.Equal(t, publishAt+1, observations, "reader must reobserve the committed pair")
			after, err := store.pair.capture(ctx)
			require.NoError(t, err)
			require.Equal(t, a, after.anchor)
			require.Equal(t, b, after.configuration)
		})
	}
}

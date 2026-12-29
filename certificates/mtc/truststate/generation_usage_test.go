// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package truststate

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

func TestGenerationVerifierPolicyRotation(t *testing.T) {
	f := newGenerationUsageFixture(t)
	pair := openGenerationTestPair(t, "bbolt")
	store, err := OpenGenerationForUpdate(t.Context(), pair.configuration.db, pair.anchor.db, f.document.Instance, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	installUsageGeneration(t, store, f.document, []GenerationLogEvidence{f.evidence}, f.now)
	view, err := store.OpenVerifier(t.Context(), 1, nil, f.now)
	if err != nil {
		t.Fatal(err)
	}
	before, err := store.pair.capture(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, der := range [][]byte{f.standalone, f.relative} {
		if _, err := view.VerifyStandalone(t.Context(), der, f.now); err != nil {
			t.Fatal("trusted interval", err)
		}
	}
	if _, _, err := view.VerifyLandmarkRelative(t.Context(), f.relative, f.now); err != nil {
		t.Fatal(err)
	}
	landmarks, err := view.RetainedLandmarks(t.Context(), f.now)
	if err != nil || len(landmarks) != 1 {
		t.Fatal("retained announcement", err)
	}
	landmarks[0].Subtrees[0].Hash[0] ^= 1
	snapshotCopy, err := view.Snapshot(t.Context(), f.now)
	if err != nil {
		t.Fatal(err)
	}
	snapshotCopy.Document.Instance.CAPublic[0] ^= 1
	policyCopy, err := view.CurrentPolicy(t.Context(), f.now)
	if err != nil {
		t.Fatal(err)
	}
	policyCopy.Certificate.CAID[0] ^= 1
	if _, err := view.VerifyStandalone(t.Context(), f.relative, f.now); err != nil {
		t.Fatal("returned metadata aliased live trust", err)
	}
	if _, err := view.VerifyStandalone(t.Context(), f.standalone, f.now.Add(45*time.Second)); err == nil {
		t.Fatal("expired leaf accepted")
	}
	if _, err := view.VerifyStandaloneForLifecycle(t.Context(), f.standalone, f.now.Add(45*time.Second)); err != nil {
		t.Fatal("lifecycle rejected otherwise valid expired leaf", err)
	}
	landmarks, err = view.RetainedLandmarks(t.Context(), f.now.Add(time.Minute))
	if err != nil || len(landmarks) != 0 {
		t.Fatal("expired landmark advertised", err)
	}
	after, err := store.pair.capture(t.Context())
	if err != nil || !equalGenerationRaw(before.configuration, after.configuration) || !equalGenerationRaw(before.anchor, after.anchor) {
		t.Fatal("verification changed durable trust", err)
	}

	// A new mirror validates the same root. Certificates still carrying the
	// old mirror are acceptable only through this newly validated retained root.
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	f.keys[1] = key
	f.document.Cosigners[1].ID = []byte{3}
	f.document.Cosigners[1].Public = key.Public().(*mldsa.PublicKey).Bytes()
	f.document.PolicyVersion++
	f.evidence = f.signedEvidence(t, 1, f.evidence.Root)
	installUsageGeneration(t, store, f.document, []GenerationLogEvidence{f.evidence}, f.now)
	if err := view.Current(t.Context(), f.now); !errors.Is(err, ErrGenerationChanged) {
		t.Fatal("old verifier survived policy change", err)
	}
	rotated, err := store.OpenVerifier(t.Context(), 1, nil, f.now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rotated.VerifyStandalone(t.Context(), f.standalone, f.now); err != nil {
		t.Fatal("newly validated root did not authorize old certificate", err)
	}
	if _, _, err := rotated.VerifyLandmarkRelative(t.Context(), f.relative, f.now); err != nil {
		t.Fatal("relative certificate lost the same newly validated root", err)
	}
	f.document.PolicyVersion++
	f.document.Logs = nil
	installUsageGeneration(t, store, f.document, nil, f.now)
	empty, err := store.OpenVerifier(t.Context(), 1, nil, f.now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := empty.VerifyStandalone(t.Context(), f.standalone, f.now); err == nil {
		t.Fatal("empty replacement accepted old mirror signatures")
	}
	if _, _, err := empty.VerifyLandmarkRelative(t.Context(), f.relative, f.now); err == nil {
		t.Fatal("empty replacement retained old roots")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := empty.Current(ctx, f.now); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation lost", err)
	}
	if _, err := store.OpenVerifier(t.Context(), 3, nil, f.now); err == nil {
		t.Fatal("outside log range accepted")
	}
}

func TestGenerationVerifierCRLFloorsAndAccess(t *testing.T) {
	f := newGenerationUsageFixture(t)
	f.document.Revocation = "crl"
	f.document.MaxCRLBytes, f.document.MaxCRLEntries = 1<<20, 10
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			pair := openGenerationTestPair(t, driver)
			store, err := OpenGenerationForUpdate(t.Context(), pair.configuration.db, pair.anchor.db, f.document.Instance, 1<<20)
			if err != nil {
				t.Fatal(err)
			}
			approval := installUsageGeneration(t, store, f.document, []GenerationLogEvidence{f.evidence}, f.now)
			use, err := OpenGenerationForUse(t.Context(), pair.configuration.db, pair.anchor.db, f.document.Instance, 1<<20)
			if err != nil {
				t.Fatal(err)
			}
			payload, _, _ := localGenerationInput(t, f.document, nil, f.now)
			if _, err := use.PrepareLocalGeneration(t.Context(), payload, approval, nil, f.now); err == nil {
				t.Fatal("runtime handle acquired administrative rights")
			}
			crl := f.crl(t, 7, false)
			if _, err := use.OpenVerifier(t.Context(), 1, crl, f.now); !errors.Is(err, ErrGenerationCRLChanged) {
				t.Fatal("verification implicitly anchored a CRL", err)
			}
			if _, err := use.RefreshGenerationCRL(t.Context(), approval.PolicyVersion, approval.Digest, crl, f.now); err != nil {
				t.Fatal("explicit acquisition", err)
			}
			view, err := use.OpenVerifier(t.Context(), 1, crl, f.now)
			if err != nil {
				t.Fatal(err)
			}
			crl[0] ^= 1
			if _, err := view.VerifyStandalone(t.Context(), f.standalone, f.now); err != nil {
				t.Fatal("owned CRL changed with caller memory", err)
			}
			for _, bad := range [][]byte{crl, f.crl(t, 6, false), f.crl(t, 7, true)} {
				if _, err := use.RefreshGenerationCRL(t.Context(), approval.PolicyVersion, approval.Digest, bad, f.now); err == nil {
					t.Fatal("invalid, regressed or conflicting CRL accepted")
				}
			}
			readOnly, err := OpenGenerationForInspection(t.Context(), pair.configuration.db, pair.anchor.db, f.document.Instance, 1<<20)
			if err != nil {
				t.Fatal(err)
			}
			newCRL := f.crl(t, 8, true)
			if _, err := readOnly.RefreshGenerationCRL(t.Context(), approval.PolicyVersion, approval.Digest, newCRL, f.now); err == nil {
				t.Fatal("inspection advanced CRL")
			}
			if _, err := use.RefreshGenerationCRL(t.Context(), approval.PolicyVersion+1, approval.Digest, newCRL, f.now); !errors.Is(err, ErrGenerationChanged) {
				t.Fatal("acquisition crossed a generation", err)
			}
			if _, err := use.RefreshGenerationCRL(t.Context(), approval.PolicyVersion, approval.Digest, newCRL, f.now); err != nil {
				t.Fatal(err)
			}
			if err := view.Current(t.Context(), f.now); !errors.Is(err, ErrGenerationCRLChanged) {
				t.Fatal("final check accepted superseded CRL", err)
			}
			fresh, err := use.OpenVerifier(t.Context(), 1, newCRL, f.now)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := fresh.VerifyStandalone(t.Context(), f.standalone, f.now); err == nil {
				t.Fatal("new CRL's revoked leaf accepted through retained root")
			}
			if err := fresh.Current(t.Context(), f.now.Add(2*time.Minute)); err == nil {
				t.Fatal("expired CRL remained usable")
			}
			// A policy may explicitly stop requiring a fresh CRL, but cannot
			// discard the durable floor when CRL checking is later re-enabled.
			without := cloneGenerationDocument(t, f.document)
			without.PolicyVersion++
			without.Logs = nil
			without.Revocation, without.MaxCRLBytes, without.MaxCRLEntries = "not-required", 0, 0
			installUsageGeneration(t, store, without, nil, f.now)
			with := cloneGenerationDocument(t, f.document)
			with.PolicyVersion = without.PolicyVersion + 1
			with.Logs = nil
			restored := installUsageGeneration(t, store, with, nil, f.now)
			if _, err := use.RefreshGenerationCRL(t.Context(), restored.PolicyVersion, restored.Digest, f.crl(t, 7, false), f.now); !errors.Is(err, ErrRollback) {
				t.Fatal("mode transition erased the CRL floor", err)
			}
		})
	}
}

func TestGenerationUsageRefusesInterruptedAcquisition(t *testing.T) {
	f := newGenerationUsageFixture(t)
	f.document.Revocation, f.document.MaxCRLBytes, f.document.MaxCRLEntries = "crl", 1<<20, 10
	pair := openGenerationTestPair(t, "bbolt")
	store, err := OpenGenerationForUpdate(t.Context(), pair.configuration.db, pair.anchor.db, f.document.Instance, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	approval := installUsageGeneration(t, store, f.document, []GenerationLogEvidence{f.evidence}, f.now)
	crl := f.crl(t, 7, false)
	if _, err := store.RefreshGenerationCRL(t.Context(), approval.PolicyVersion, approval.Digest, crl, f.now); err != nil {
		t.Fatal(err)
	}
	before, current, document, err := store.currentDocument(t.Context(), f.now)
	if err != nil {
		t.Fatal(err)
	}
	// Stop after the real anchor transaction, as on process loss before the
	// second domain. The next ordinary acquisition must not complete it.
	newCRL := f.crl(t, 8, false)
	policy, err := document.policyForLog(1, f.now)
	if err != nil {
		t.Fatal(err)
	}
	policy.Certificate.CRLDER = newCRL
	status, err := certificate.InspectCurrentCRL(policy.Certificate)
	if err != nil {
		t.Fatal(err)
	}
	current.security.CRL = &generationCRL{Number: status.Number, DERHash: status.DERHash}
	raw, err := store.pair.anchor.encodeComplete(current.security, current.policy.Payload)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.pair.anchor.publish(t.Context(), before.anchor, raw); err != nil {
		t.Fatal(err)
	}
	if _, err := store.RefreshGenerationCRL(t.Context(), approval.PolicyVersion, approval.Digest, newCRL, f.now); !errors.Is(err, ErrGenerationIncomplete) {
		t.Fatal("ordinary acquisition completed interruption", err)
	}
	if _, err := store.OpenVerifier(t.Context(), 1, newCRL, f.now); !errors.Is(err, ErrGenerationIncomplete) {
		t.Fatal("verification completed interruption", err)
	}
	after, err := store.pair.capture(t.Context())
	if err != nil || !equalGenerationRaw(before.configuration, after.configuration) {
		t.Fatal("ordinary path modified configuration", err)
	}
}

func TestGenerationVerifierRejectsClockBeforeCRL(t *testing.T) {
	f := newGenerationUsageFixture(t)
	f.document.Logs = nil
	f.document.Revocation, f.document.MaxCRLBytes, f.document.MaxCRLEntries = "crl", 1<<20, 10
	pair := openGenerationTestPair(t, "bbolt")
	store, err := OpenGenerationForUpdate(t.Context(), pair.configuration.db, pair.anchor.db, f.document.Instance, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	approval := installUsageGeneration(t, store, f.document, nil, f.now)
	crl := f.crl(t, 7, false)
	if _, err := store.RefreshGenerationCRL(t.Context(), approval.PolicyVersion, approval.Digest, crl, f.now); err != nil {
		t.Fatal(err)
	}
	view, err := store.OpenVerifier(t.Context(), 1, crl, f.now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := view.VerifyStandalone(t.Context(), f.standalone, f.now); err != nil {
		t.Fatal(err)
	}
	if _, err := view.RetainedLandmarks(t.Context(), f.now.Add(-2*time.Minute)); err == nil {
		t.Fatal("clock before thisUpdate authorized an announcement")
	}
	if err := view.Current(t.Context(), f.now.Add(-time.Minute)); err != nil {
		t.Fatal("inclusive thisUpdate bound rejected", err)
	}
}

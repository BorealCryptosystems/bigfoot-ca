// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package truststate

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/smallstep/nosql"
)

func localGenerationInput(t *testing.T, document TrustGenerationV1, logs []GenerationLogEvidence, now time.Time) ([]byte, TrustTransitionApproval, []byte) {
	t.Helper()
	payload, err := EncodeTrustGenerationV1(document, now, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	approval := TrustTransitionApproval{PolicyVersion: document.PolicyVersion, Digest: sha256.Sum256(payload), Validation: document.Validation}
	var evidence []byte
	if logs != nil {
		identity, err := document.Instance.Identity()
		if err != nil {
			t.Fatal(err)
		}
		evidence, err = json.Marshal(GenerationEvidenceV1{FormatVersion: 1, Instance: identity,
			PolicyVersion: document.PolicyVersion, Digest: approval.Digest, Logs: logs})
		if err != nil {
			t.Fatal(err)
		}
	}
	return payload, approval, evidence
}

func TestGenerationLocalPreparationAndCompletion(t *testing.T) {
	document, logEvidence, _, now := generationEvidenceFixture(t)
	logEvidence.PreviousConsistency = nil
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			pair := openGenerationTestPair(t, driver)
			store, err := OpenGenerationForUpdate(t.Context(), pair.configuration.db, pair.anchor.db, document.Instance, 1<<20)
			if err != nil {
				t.Fatal(err)
			}
			payload, approval, evidence := localGenerationInput(t, document, []GenerationLogEvidence{logEvidence}, now)
			prepared, err := store.PrepareLocalGeneration(t.Context(), payload, approval, evidence, now)
			if err != nil {
				t.Fatal("real preparation failed", err)
			}
			if _, err := store.ReadGeneration(t.Context(), now); !errors.Is(err, ErrGenerationUninitialized) {
				t.Fatal("preparation wrote trust", err)
			}
			payload[0] ^= 1
			evidence[0] ^= 1
			result, err := store.ApplyGeneration(t.Context(), prepared, now)
			if err != nil || result.Application != GenerationInstalled || result.Digest != approval.Digest {
				t.Fatal("owned prepared state changed with caller buffers", err)
			}
			snapshot, err := store.ReadGeneration(t.Context(), now)
			if err != nil || snapshot.Version != document.PolicyVersion || len(snapshot.Document.Logs[0].Retained) != 1 {
				t.Fatal("installed generation unavailable", err)
			}
			snapshot.Document.Instance.CAPublic[0] ^= 1
			if _, err := store.ReadGeneration(t.Context(), now); err != nil {
				t.Fatal("inspection aliases internal policy", err)
			}
			urgent := cloneGenerationDocument(t, document)
			urgent.PolicyVersion++
			urgent.Logs = nil
			urgent.Revocation = "crl"
			urgent.MaxCRLBytes = 1 << 20
			urgent.MaxCRLEntries = 10
			nextPayload, nextApproval, _ := localGenerationInput(t, urgent, nil, now)
			next, err := store.PrepareLocalGeneration(t.Context(), nextPayload, nextApproval, nil, now)
			if err != nil {
				t.Fatal("urgent empty generation demanded fresh CRL or checkpoint", err)
			}
			if len(next.security.Heads) != 1 || next.security.Heads[0].Root != logEvidence.Root {
				t.Fatal("empty replacement discarded checkpoint floor")
			}
			anchor, err := next.pair.anchor.encodeComplete(next.security, next.payload)
			if err != nil {
				t.Fatal(err)
			}
			if err := next.pair.anchor.publish(t.Context(), next.before.anchor, anchor); err != nil {
				t.Fatal(err)
			}
			if _, err := store.ReadGeneration(t.Context(), now); !errors.Is(err, ErrGenerationIncomplete) {
				t.Fatal("ordinary read completed interrupted installation", err)
			}
			heads, err := store.ExportGenerationHeads(t.Context())
			if err != nil || heads.PolicyVersion != urgent.PolicyVersion || len(heads.Heads) != 1 || heads.Heads[0].Root != logEvidence.Root {
				t.Fatal("dominant anchor not exported during interruption", err)
			}
			if _, err := store.ReadGeneration(t.Context(), now); !errors.Is(err, ErrGenerationIncomplete) {
				t.Fatal("heads export completed publication", err)
			}
			completion, err := store.PrepareLocalGeneration(t.Context(), nextPayload, nextApproval, nil, now)
			if err != nil {
				t.Fatal(err)
			}
			result, err = store.ApplyGeneration(t.Context(), completion, now)
			if err != nil || result.Application != GenerationMetadataCompleted {
				t.Fatal("exact explicit completion failed", err)
			}
			snapshot, err = store.ReadGeneration(t.Context(), now)
			if err != nil || len(snapshot.Document.Logs) != 0 || snapshot.Document.Revocation != "crl" {
				t.Fatal("empty replacement not active", err)
			}
			again, err := store.PrepareLocalGeneration(t.Context(), nextPayload, nextApproval, nil, now)
			if err != nil {
				t.Fatal(err)
			}
			result, err = store.ApplyGeneration(t.Context(), again, now)
			if err != nil || result.Application != GenerationAlreadyConsistent {
				t.Fatal("coherent pair not distinguished", err)
			}
			if _, err := store.ApplyGeneration(t.Context(), prepared, now); !errors.Is(err, ErrPreparationStale) {
				t.Fatal("old preparation reused after transition", err)
			}
		})
	}
}

func TestGenerationPreparationBindingRefusals(t *testing.T) {
	document, logEvidence, _, now := generationEvidenceFixture(t)
	logEvidence.PreviousConsistency = nil
	pair := openGenerationTestPair(t, "bbolt")
	store, err := OpenGenerationForUpdate(t.Context(), pair.configuration.db, pair.anchor.db, document.Instance, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	payload, approval, evidence := localGenerationInput(t, document, []GenerationLogEvidence{logEvidence}, now)
	for name, change := range map[string]func(*TrustTransitionApproval){
		"version":    func(a *TrustTransitionApproval) { a.PolicyVersion++ },
		"digest":     func(a *TrustTransitionApproval) { a.Digest[0] ^= 1 },
		"mode":       func(a *TrustTransitionApproval) { a.Validation.Mode = "delegated" },
		"local SPKI": func(a *TrustTransitionApproval) { a.ServiceSPKI[0] = 1 },
	} {
		t.Run(name, func(t *testing.T) {
			bad := approval
			change(&bad)
			if _, err := store.PrepareLocalGeneration(t.Context(), payload, bad, evidence, now); err == nil {
				t.Fatal("unapproved generation accepted")
			}
		})
	}
	if _, err := store.PrepareLocalGeneration(t.Context(), payload, approval, nil, now); err == nil {
		t.Fatal("retained roots accepted without proof")
	}
	if _, err := store.ApplyGeneration(t.Context(), new(PreparedGeneration), now); err == nil {
		t.Fatal("fabricated preparation accepted")
	}
	prepared, err := store.PrepareLocalGeneration(t.Context(), payload, approval, evidence, now)
	if err != nil {
		t.Fatal(err)
	}
	missingHead := prepared.security
	missingHead.Heads = nil
	if document.matchesSecurity(missingHead) == nil {
		t.Fatal("retained roots accepted without their durable reference head")
	}
	other, err := OpenGenerationForUpdate(t.Context(), pair.configuration.db, pair.anchor.db, document.Instance, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.ApplyGeneration(t.Context(), prepared, now); err == nil {
		t.Fatal("preparation applied by another owner")
	}
	if _, err := OpenGenerationForInspection(t.Context(), pair.configuration.db, pair.anchor.db, document.Instance, 1<<20); !errors.Is(err, ErrGenerationUninitialized) {
		t.Fatal("inspection adopted empty stores", err)
	}
	if err := nosql.CheckValueCapacity(nil, generationTable, 1); err == nil {
		t.Fatal("nil capacity owner accepted")
	}
	if err := nosql.CheckValueCapacity(pair.configuration.db, nil, 1); err == nil {
		t.Fatal("empty capacity table accepted")
	}
}

func TestGenerationLimitChangePublication(t *testing.T) {
	document, now := generationDocumentFixture(t)
	document.MaxRevokedRanges = 6
	document.RevokedRanges = []GenerationSerialRange{
		{Start: 1, End: "2"}, {Start: 3, End: "4"}, {Start: 5, End: "6"},
		{Start: 7, End: "8"}, {Start: 9, End: "10"}, {Start: 11, End: "12"},
	}
	pair := openGenerationTestPair(t, "bbolt")
	store, err := OpenGenerationForUpdate(t.Context(), pair.configuration.db, pair.anchor.db, document.Instance, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	payload, approval, _ := localGenerationInput(t, document, nil, now)
	prepared, err := store.PrepareLocalGeneration(t.Context(), payload, approval, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.ApplyGeneration(t.Context(), prepared, now); err != nil {
		t.Fatal(err)
	}
	document.PolicyVersion++
	document.MaxRevokedRanges = 1
	document.RevokedRanges = []GenerationSerialRange{{Start: 1, End: "12"}}
	payload, approval, _ = localGenerationInput(t, document, nil, now)
	prepared, err = store.PrepareLocalGeneration(t.Context(), payload, approval, nil, now)
	if err != nil {
		t.Fatal("coalesced smaller range budget rejected at preparation", err)
	}
	newBudget, err := prepared.pair.configuration.limits.maxBytes()
	if err != nil || prepared.pair.configuration.readSecurityBytes <= newBudget {
		t.Fatal("fixture did not exercise an old record larger than the new budget", err)
	}
	if _, err := store.ApplyGeneration(t.Context(), prepared, now); err != nil {
		t.Fatal("coalesced smaller range budget rejected at publication", err)
	}
	inspection, err := OpenGenerationForInspection(t.Context(), pair.configuration.db, pair.anchor.db, document.Instance, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	read, err := inspection.ReadGeneration(t.Context(), now)
	if err != nil || read.Document.MaxRevokedRanges != 1 || read.Document.RevokedRanges[0].End != "12" {
		t.Fatal("new limit/floor not retained", err)
	}
	if _, err := inspection.PrepareLocalGeneration(t.Context(), payload, approval, nil, now); err == nil {
		t.Fatal("inspection owner prepared mutation")
	}
	data, err := json.Marshal(read.Document)
	if err != nil || !bytes.Equal(data, payload) {
		t.Fatal("installed approved bytes changed", err)
	}
}

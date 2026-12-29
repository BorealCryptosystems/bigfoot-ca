// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package truststate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

func generationEvidenceFixture(t *testing.T) (TrustGenerationV1, GenerationLogEvidence, generationHead, time.Time) {
	t.Helper()
	return generationEvidenceFixtureForEntries(t, [][]byte{[]byte("entry one"), []byte("entry two"), []byte("entry three"), []byte("entry four")})
}

func generationEvidenceFixtureForEntries(t *testing.T, entries [][]byte) (TrustGenerationV1, GenerationLogEvidence, generationHead, time.Time) {
	t.Helper()
	document, now := generationDocumentFixture(t)
	document.Cosigners = nil
	document.MinimumValid = 3
	document.Limits.MaxCosignatures = 3
	tree, err := merkle.NewTree(entries, 4)
	if err != nil {
		t.Fatal(err)
	}
	root, err := tree.SubtreeHash(0, 2)
	if err != nil {
		t.Fatal(err)
	}
	oldRoot, err := tree.SubtreeHash(0, 1)
	if err != nil {
		t.Fatal(err)
	}
	previous := generationHead{Log: 1, Size: 1, Root: oldRoot}
	previousPath, err := tree.ConsistencyProof(0, 1, 2)
	if err != nil {
		t.Fatal(err)
	}
	evidence := GenerationLogEvidence{Number: 1, Size: 2, Root: root, PreviousConsistency: previousPath}
	document.Logs = []GenerationLog{{Number: 1, ValidatedAt: now.Unix(),
		Active:   []GenerationLandmark{{Number: 1, Size: 2, ExpiresAt: now.Unix() + 60}},
		Retained: []certificate.GenericLandmark{{Number: 1, Size: 2, ExpiresAt: now.Unix() + 60}},
	}}
	left, right, err := merkle.Cover(0, 2)
	if err != nil {
		t.Fatal(err)
	}
	for _, interval := range []merkle.Interval{left, right} {
		subtree, err := tree.SubtreeHash(interval.Start, interval.End)
		if err != nil {
			t.Fatal(err)
		}
		path, err := tree.ConsistencyProof(interval.Start, interval.End, 2)
		if err != nil {
			t.Fatal(err)
		}
		document.Logs[0].Retained[0].Subtrees = append(document.Logs[0].Retained[0].Subtrees,
			certificate.GenericTrustedSubtree{Start: interval.Start, End: interval.End, Hash: subtree[:]})
		evidence.Subtrees = append(evidence.Subtrees, GenerationSubtreeEvidence{
			Landmark: 1, Start: interval.Start, End: interval.End, Consistency: path,
		})
	}
	for index, role := range []string{"issuer", "mirror", "witness"} {
		id := []byte{byte(index + 1)}
		key, err := mldsa.GenerateKey(mldsa.MLDSA44())
		if err != nil {
			t.Fatal(err)
		}
		public := key.Public().(*mldsa.PublicKey).Bytes()
		if index == 0 {
			document.Instance.CAPublic = bytes.Clone(public)
		}
		document.Cosigners = append(document.Cosigners, GenerationCosigner{ID: id, Role: role, Algorithm: "ML-DSA-44", Public: public, Required: true})
		name, err := certificate.Name(id)
		if err != nil {
			t.Fatal(err)
		}
		signer, err := cosign.NewSigner(name, key)
		if err != nil {
			t.Fatal(err)
		}
		origin, err := certificate.LogOrigin(document.Instance.CAID, 1)
		if err != nil {
			t.Fatal(err)
		}
		size := uint64(2)
		if index == 1 {
			size = 4
		}
		signedRoot, err := tree.SubtreeHash(0, size)
		if err != nil {
			t.Fatal(err)
		}
		signature, err := signer.Sign(origin, uint64(now.Unix()), 0, size, signedRoot)
		if err != nil {
			t.Fatal(err)
		}
		text, err := cosign.NoteText(origin, size, signedRoot)
		if err != nil {
			t.Fatal(err)
		}
		line, err := signer.NoteLine(signature)
		if err != nil {
			t.Fatal(err)
		}
		note := append(append(text, '\n'), line...)
		path, err := tree.ConsistencyProof(0, 2, size)
		if err != nil {
			t.Fatal(err)
		}
		evidence.Cosigners = append(evidence.Cosigners, GenerationCheckpointEvidence{ID: id, Note: note, Consistency: path})
	}
	if err := document.validate(now); err != nil {
		t.Fatal("invalid fixture document", err)
	}
	return document, evidence, previous, now
}

func cloneGenerationEvidence(t *testing.T, original GenerationLogEvidence) GenerationLogEvidence {
	t.Helper()
	data, err := json.Marshal(original)
	if err != nil {
		t.Fatal(err)
	}
	var clone GenerationLogEvidence
	if err := json.Unmarshal(data, &clone); err != nil {
		t.Fatal(err)
	}
	return clone
}

func TestGenerationEvidenceFullQuorumAndContinuity(t *testing.T) {
	document, evidence, previous, now := generationEvidenceFixture(t)
	head, err := verifyGenerationLogEvidence(t.Context(), document, document.Logs[0], evidence, &previous, now, false)
	if err != nil || head.Log != 1 || head.Size != 2 || head.Root != evidence.Root {
		t.Fatal("three genuine signatures and larger mirror checkpoint failed", err)
	}
	newPolicy := cloneGenerationDocument(t, document)
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	newPolicy.PolicyVersion++
	newPolicy.Cosigners[1].Public = key.Public().(*mldsa.PublicKey).Bytes()
	if _, err := verifyGenerationLogEvidence(t.Context(), newPolicy, newPolicy.Logs[0], evidence, &previous, now, false); err == nil {
		t.Fatal("unchanged subtree hash bypassed new cosigner validation")
	}
	for name, change := range map[string]func(*GenerationLogEvidence){
		"missing witness":           func(e *GenerationLogEvidence) { e.Cosigners = e.Cosigners[:2] },
		"missing newer consistency": func(e *GenerationLogEvidence) { e.Cosigners[1].Consistency = nil },
		"bad signature":             func(e *GenerationLogEvidence) { e.Cosigners[0].Note[len(e.Cosigners[0].Note)-3] ^= 1 },
		"duplicate signer":          func(e *GenerationLogEvidence) { e.Cosigners[2] = e.Cosigners[1] },
		"unknown signer":            func(e *GenerationLogEvidence) { e.Cosigners[2].ID = []byte{9} },
		"foreign log":               func(e *GenerationLogEvidence) { e.Number = 2 },
		"reference root":            func(e *GenerationLogEvidence) { e.Root[0] ^= 1 },
		"destination consistency":   func(e *GenerationLogEvidence) { e.PreviousConsistency = nil },
		"subtree interval":          func(e *GenerationLogEvidence) { e.Subtrees[0].Start = 1 },
		"subtree absent":            func(e *GenerationLogEvidence) { e.Subtrees = nil },
		"superfluous subtree path":  func(e *GenerationLogEvidence) { e.Subtrees[0].Consistency = []merkle.Hash{{1}} },
		"hash budget":               func(e *GenerationLogEvidence) { e.Cosigners[1].Consistency = make([]merkle.Hash, 97) },
	} {
		t.Run(name, func(t *testing.T) {
			bad := cloneGenerationEvidence(t, evidence)
			change(&bad)
			if _, err := verifyGenerationLogEvidence(t.Context(), document, document.Logs[0], bad, &previous, now, false); err == nil {
				t.Fatal("invalid evidence accepted")
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := verifyGenerationLogEvidence(ctx, document, document.Logs[0], evidence, &previous, now, false); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation lost", err)
	}
	badRoot := cloneGenerationDocument(t, document)
	badRoot.Logs[0].Retained[0].Subtrees[0].Hash[0] ^= 1
	if _, err := verifyGenerationLogEvidence(t.Context(), badRoot, badRoot.Logs[0], evidence, &previous, now, false); err == nil {
		t.Fatal("subtree not consistent with signed reference accepted")
	}
}

func TestGenerationEvidenceDelegationKeepsDestinationChecks(t *testing.T) {
	document, evidence, previous, now := generationEvidenceFixture(t)
	evidence.Subtrees = nil
	if _, err := verifyGenerationLogEvidence(t.Context(), document, document.Logs[0], evidence, &previous, now, true); err != nil {
		t.Fatal(err)
	}
	evidence.PreviousConsistency = nil
	if _, err := verifyGenerationLogEvidence(t.Context(), document, document.Logs[0], evidence, &previous, now, true); err == nil {
		t.Fatal("delegation bypassed destination continuity")
	}
	// This internal helper does not authenticate a delegated service. The
	// public preparation boundary must establish that separate assurance.
}

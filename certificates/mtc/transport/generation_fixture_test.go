// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/smallstep/nosql/database"
)

func generationTransportStore(t *testing.T, pin truststate.TrustInstancePin) *truststate.GenerationStore {
	t.Helper()
	open := func() database.DB {
		owner, err := authoritydb.OpenForRole(&authoritydb.Config{Type: "bbolt", DataSource: filepath.Join(t.TempDir(), "state.db")})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := owner.Shutdown(); err != nil {
				t.Error(err)
			}
		})
		if err := owner.CreateTable([]byte("bigfoot_mtc_generation_v1")); err != nil {
			t.Fatal(err)
		}
		return owner
	}
	store, err := truststate.OpenGenerationForUpdate(t.Context(), open(), open(), pin, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	return store
}

func generationTransportDocument(t *testing.T, origin string, leaf *x509.Certificate) (truststate.TrustGenerationV1,
	[]byte, truststate.TrustTransitionApproval, []byte, []byte,
) {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	public := key.Public().(*mldsa.PublicKey).Bytes()
	now := time.Now().UTC().Truncate(time.Second)
	document := truststate.TrustGenerationV1{
		FormatVersion: 1,
		Instance: truststate.TrustInstancePin{FormatVersion: 1, AuthorityID: "test-ca", CAID: []byte{1},
			CAAlgorithm: "ML-DSA-44", CAPublic: public, MerkleAlgorithm: "RFC9162-SHA256"},
		PolicyVersion: 1, ExpiresAt: now.Add(time.Hour).Unix(), Distribution: "trusted-update",
		Validation:   truststate.GenerationValidation{Mode: "delegated", Origin: origin, Role: "subtree-validation-authority"},
		LogRange:     truststate.GenerationLogRange{First: 1, Last: 1},
		Cosigners:    []truststate.GenerationCosigner{{ID: []byte{1}, Role: "issuer", Algorithm: "ML-DSA-44", Public: public, Required: true}},
		MinimumValid: 1, Revocation: "not-required", MaxRevokedRanges: 4,
		Mode: certificate.TrustDirectKey, Purpose: x509.ExtKeyUsageServerAuth, Limits: certificate.DefaultLimits(),
	}
	tree, err := merkle.NewTree([][]byte{[]byte("one"), []byte("two")}, 2)
	if err != nil {
		t.Fatal(err)
	}
	root, err := tree.SubtreeHash(0, 2)
	if err != nil {
		t.Fatal(err)
	}
	log := truststate.GenerationLog{Number: 1, ValidatedAt: now.Unix(),
		Active:   []truststate.GenerationLandmark{{Number: 1, Size: 2, ExpiresAt: now.Add(time.Hour).Unix()}},
		Retained: []certificate.GenericLandmark{{Number: 1, Size: 2, ExpiresAt: now.Add(time.Hour).Unix()}},
	}
	evidence := truststate.GenerationLogEvidence{Number: 1, Size: 2, Root: root}
	for start := uint64(0); start < 2; start++ {
		hash, err := tree.SubtreeHash(start, start+1)
		if err != nil {
			t.Fatal(err)
		}
		path, err := tree.ConsistencyProof(start, start+1, 2)
		if err != nil {
			t.Fatal(err)
		}
		log.Retained[0].Subtrees = append(log.Retained[0].Subtrees, certificate.GenericTrustedSubtree{Start: start, End: start + 1, Hash: hash[:]})
		evidence.Subtrees = append(evidence.Subtrees, truststate.GenerationSubtreeEvidence{Landmark: 1, Start: start, End: start + 1, Consistency: path})
	}
	document.Logs = []truststate.GenerationLog{log}
	name, err := certificate.Name([]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	signer, err := cosign.NewSigner(name, key)
	if err != nil {
		t.Fatal(err)
	}
	logOrigin, err := certificate.LogOrigin(document.Instance.CAID, 1)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := signer.Sign(logOrigin, uint64(now.Unix()), 0, 2, root)
	if err != nil {
		t.Fatal(err)
	}
	text, err := cosign.NoteText(logOrigin, 2, root)
	if err != nil {
		t.Fatal(err)
	}
	line, err := signer.NoteLine(signature)
	if err != nil {
		t.Fatal(err)
	}
	evidence.Cosigners = []truststate.GenerationCheckpointEvidence{{ID: []byte{1}, Note: append(append(text, '\n'), line...)}}
	payload, err := truststate.EncodeTrustGenerationV1(document, now, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	approval := truststate.TrustTransitionApproval{PolicyVersion: 1, Digest: sha256.Sum256(payload),
		Validation: document.Validation, ServiceSPKI: sha256.Sum256(leaf.RawSubjectPublicKeyInfo)}
	identity, err := document.Instance.Identity()
	if err != nil {
		t.Fatal(err)
	}
	wire := truststate.GenerationEvidenceV1{FormatVersion: 1, Instance: identity, PolicyVersion: 1, Digest: approval.Digest,
		Logs: []truststate.GenerationLogEvidence{evidence}}
	local, err := json.Marshal(wire)
	if err != nil {
		t.Fatal(err)
	}
	wire.Logs[0].Subtrees = nil
	delegated, err := json.Marshal(wire)
	if err != nil {
		t.Fatal(err)
	}
	return document, payload, approval, local, delegated
}

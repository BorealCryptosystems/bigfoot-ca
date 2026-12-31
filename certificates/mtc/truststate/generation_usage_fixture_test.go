// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package truststate

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"math/big"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

type generationUsageFixture struct {
	document             TrustGenerationV1
	keys                 []*mldsa.PrivateKey
	evidence             GenerationLogEvidence
	standalone, relative []byte
	now                  time.Time
}

func newGenerationUsageFixture(t *testing.T) generationUsageFixture {
	t.Helper()
	return newGenerationUsageFixtureAt(t, time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
}

func newGenerationUsageFixtureAt(t *testing.T, now time.Time) generationUsageFixture {
	t.Helper()
	document, _ := generationDocumentFixture(t)
	document.ExpiresAt = now.Add(time.Hour).Unix()
	document.Cosigners = nil
	document.MinimumValid = 2
	f := generationUsageFixture{document: document, now: now}
	for i, role := range []string{"issuer", "mirror"} {
		key, err := mldsa.GenerateKey(mldsa.MLDSA44())
		if err != nil {
			t.Fatal(err)
		}
		f.keys = append(f.keys, key)
		public := key.Public().(*mldsa.PublicKey).Bytes()
		f.document.Cosigners = append(f.document.Cosigners, GenerationCosigner{
			ID: []byte{byte(i + 1)}, Role: role, Algorithm: "ML-DSA-44", Public: public, Required: true,
		})
		if i == 0 {
			f.document.Instance.CAPublic = bytes.Clone(public)
		}
	}
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	entry, tbs, err := certificate.BuildEntry(&x509.Certificate{
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(30 * time.Second),
		DNSNames: []string{"example.test"}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, spki, f.document.Instance.CAID, 1, 0, f.document.Limits)
	if err != nil {
		t.Fatal(err)
	}
	root := merkle.LeafHash(entry)
	f.document.DNSName = "example.test"
	f.document.Logs = []GenerationLog{{Number: 1, ValidatedAt: now.Unix(),
		Active: []GenerationLandmark{{Number: 1, Size: 1, ExpiresAt: now.Add(time.Minute).Unix()}},
		Retained: []certificate.GenericLandmark{{Number: 1, Size: 1, ExpiresAt: now.Add(time.Minute).Unix(),
			Subtrees: []certificate.GenericTrustedSubtree{{Start: 0, End: 1, Hash: root[:]}}}},
	}}
	proof := merkle.Proof{Subtree: merkle.Interval{Start: 0, End: 1}}
	f.relative, err = certificate.Assemble(tbs, proof, f.document.Limits)
	if err != nil {
		t.Fatal(err)
	}
	origin, err := certificate.LogOrigin(f.document.Instance.CAID, 1)
	if err != nil {
		t.Fatal(err)
	}
	for i, key := range f.keys {
		id := f.document.Cosigners[i].ID
		name, err := certificate.Name(id)
		if err != nil {
			t.Fatal(err)
		}
		signer, err := cosign.NewSigner(name, key)
		if err != nil {
			t.Fatal(err)
		}
		signature, err := signer.Sign(origin, 0, 0, 1, root)
		if err != nil {
			t.Fatal(err)
		}
		proof.Signatures = append(proof.Signatures, merkle.Cosignature{ID: id, Signature: signature.Bytes})
	}
	f.standalone, err = certificate.Assemble(tbs, proof, f.document.Limits)
	if err != nil {
		t.Fatal(err)
	}
	f.evidence = f.signedEvidence(t, 1, root)
	return f
}

func (f generationUsageFixture) signedEvidence(t *testing.T, log uint16, root merkle.Hash) GenerationLogEvidence {
	t.Helper()
	return f.signedSize(t, log, 1, root)
}
func (f generationUsageFixture) signedSize(t *testing.T, log uint16, size uint64, root merkle.Hash) GenerationLogEvidence {
	t.Helper()
	proof := GenerationLogEvidence{Number: log, Size: size, Root: root,
		Subtrees: []GenerationSubtreeEvidence{{Landmark: 1, Start: 0, End: 1}}}
	origin, err := certificate.LogOrigin(f.document.Instance.CAID, log)
	if err != nil {
		t.Fatal(err)
	}
	for i, key := range f.keys {
		id := f.document.Cosigners[i].ID
		name, err := certificate.Name(id)
		if err != nil {
			t.Fatal(err)
		}
		signer, err := cosign.NewSigner(name, key)
		if err != nil {
			t.Fatal(err)
		}
		signature, err := signer.Sign(origin, uint64(f.now.Unix()), 0, size, root)
		if err != nil {
			t.Fatal(err)
		}
		text, err := cosign.NoteText(origin, size, root)
		if err != nil {
			t.Fatal(err)
		}
		line, err := signer.NoteLine(signature)
		if err != nil {
			t.Fatal(err)
		}
		proof.Cosigners = append(proof.Cosigners, GenerationCheckpointEvidence{ID: id, Note: append(append(text, '\n'), line...)})
	}
	return proof
}

func (f generationUsageFixture) crl(t *testing.T, number int64, revoked bool) []byte {
	t.Helper()
	name, err := certificate.IssuerName(f.document.Instance.CAID)
	if err != nil {
		t.Fatal(err)
	}
	issuer := &x509.Certificate{RawSubject: name, SubjectKeyId: f.document.Instance.CAID, KeyUsage: x509.KeyUsageCRLSign}
	list := &x509.RevocationList{Number: big.NewInt(number), ThisUpdate: f.now.Add(-time.Minute), NextUpdate: f.now.Add(2 * time.Minute)}
	if revoked {
		list.RevokedCertificateEntries = []x509.RevocationListEntry{{SerialNumber: new(big.Int).SetUint64(1 << 48), RevocationTime: f.now.Add(-time.Second)}}
	}
	der, err := x509.CreateRevocationList(rand.Reader, list, issuer, f.keys[0])
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func installUsageGeneration(t *testing.T, store *GenerationStore, document TrustGenerationV1, evidence []GenerationLogEvidence, now time.Time) TrustTransitionApproval {
	t.Helper()
	payload, approval, proof := localGenerationInput(t, document, evidence, now)
	prepared, err := store.PrepareLocalGeneration(t.Context(), payload, approval, proof, now)
	if err != nil {
		t.Fatal("prepare usage generation", err)
	}
	if _, err := store.ApplyGeneration(t.Context(), prepared, now); err != nil {
		t.Fatal("apply usage generation", err)
	}
	return approval
}

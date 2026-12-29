// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package issuer

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"path/filepath"
	"testing"
	"time"

	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/guard"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/smallstep/nosql/database"
	"github.com/stretchr/testify/require"
)

// This exercises the read-only validator with real nosql storage and genuine
// signatures. The corpus deliberately includes proofs signed by an old key
// beyond its recorded retirement prefix; mathematical validity is not enough.
func TestHistoricalMirrorRequiresExactStoredPrefix(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		for _, scenario := range []string{"covered", "subtree-beyond", "index-beyond", "not-stored", "wrong-index", "bad-signature"} {
			t.Run(driver+"/"+scenario, func(t *testing.T) {
				dir := t.TempDir()
				owner, err := authoritydb.OpenForRole(&authoritydb.Config{Type: driver, DataSource: filepath.Join(dir, "journal")})
				require.NoError(t, err)
				defer func() { require.NoError(t, owner.Shutdown()) }()
				for _, table := range [][]byte{ledger.NoSQLJournalTable(), ledger.NoSQLACMEOrderTable()} {
					require.NoError(t, owner.CreateTable(table))
				}
				caID, oldID, currentID := []byte{1}, []byte{2}, []byte{3}
				origin, err := certificate.LogOrigin(caID, 1)
				require.NoError(t, err)
				tx := new(database.Tx)
				_, err = ledger.AddInitialNoSQLJournalState(tx, origin)
				require.NoError(t, err)
				require.NoError(t, owner.UpdateContext(t.Context(), tx))
				limits := certificate.DefaultLimits()
				journal, err := ledger.OpenLocalNoSQLJournal(owner, origin, 2, limits.MaxCertificateBytes, limits.MaxCertificateBytes)
				require.NoError(t, err)
				newSigner := func(id []byte) *cosign.Signer {
					name, err := certificate.Name(id)
					require.NoError(t, err)
					key, err := mldsa.GenerateKey(mldsa.MLDSA44())
					require.NoError(t, err)
					signer, err := cosign.NewSigner(name, key)
					require.NoError(t, err)
					return signer
				}
				caSigner, oldSigner, currentSigner := newSigner(caID), newSigner(oldID), newSigner(currentID)
				g, err := guard.Open(filepath.Join(dir, "guard"), origin, 2)
				require.NoError(t, err)
				defer func() { require.NoError(t, g.Close()) }()
				now := time.Now().UTC().Truncate(time.Second)
				template := &x509.Certificate{NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
					DNSNames: []string{"example.test"}, KeyUsage: x509.KeyUsageDigitalSignature}
				public, _, err := ed25519.GenerateKey(rand.Reader)
				require.NoError(t, err)
				spki, err := x509.MarshalPKIXPublicKey(public)
				require.NoError(t, err)
				var payloads [2][]byte
				for index := uint64(0); index < 2; index++ {
					entry, tbs, err := certificate.BuildEntry(template, spki, caID, 1, index, limits)
					require.NoError(t, err)
					payloads[index] = tbs
					_, err = journal.AppendAuthorizedIssuance([32]byte{byte(index + 1)},
						func(uint64) ([]byte, []byte, error) { return entry, tbs, nil },
						func(uint64, []byte) error { return ledger.ErrConflict })
					require.NoError(t, err)
					prepared, found, err := journal.Prepare(1)
					require.NoError(t, err)
					require.True(t, found)
					consistency, err := journal.ConsistencyProof(prepared.Candidate.PreviousSize, prepared.Candidate.Size)
					require.NoError(t, err)
					_, err = g.Reserve(prepared.ID, prepared.Candidate, consistency)
					require.NoError(t, err)
					require.NoError(t, g.Confirm(prepared.ID))
					reservation, found, err := g.Lookup(prepared.ID)
					require.NoError(t, err)
					require.True(t, found)
					caSignature, err := caSigner.Sign(origin, uint64(now.Unix()), 0, prepared.Candidate.Size, prepared.Candidate.Root)
					require.NoError(t, err)
					mirrorSignature, err := oldSigner.Sign(origin, uint64(now.Unix()), 0, prepared.Candidate.Size, prepared.Candidate.Root)
					require.NoError(t, err)
					require.NoError(t, journal.Publish(prepared, reservation, caSignature, mirrorSignature, caSigner.Public(), oldSigner.Public()))
					if index == 0 {
						tx := new(database.Tx)
						identity, head, err := ledger.AddNoSQLJournalHeadCheck(t.Context(), tx, owner, origin, 2, limits.MaxCertificateBytes, limits.MaxCertificateBytes)
						require.NoError(t, err)
						require.NoError(t, ledger.AddNoSQLHistoricalMirror(t.Context(), tx, owner, identity, head, oldID, oldSigner.Public().Bytes()))
						require.NoError(t, owner.UpdateContext(t.Context(), tx))
					}
				}
				index, start, end := uint64(0), uint64(0), uint64(1)
				if scenario == "subtree-beyond" {
					end = 2
				}
				if scenario == "index-beyond" {
					index, start, end = 1, 1, 2
				}
				root, err := journal.RangeHash(start, end)
				require.NoError(t, err)
				inclusion, err := journal.InclusionProof(start, end, index)
				require.NoError(t, err)
				proof := merkle.Proof{Subtree: merkle.Interval{Start: start, End: end}, Inclusion: inclusion}
				for n, signer := range []*cosign.Signer{caSigner, oldSigner} {
					signature, err := signer.Sign(origin, 0, start, end, root)
					require.NoError(t, err)
					proof.Signatures = append(proof.Signatures, merkle.Cosignature{ID: [][]byte{caID, oldID}[n], Signature: signature.Bytes})
				}
				der, err := certificate.Assemble(payloads[index], proof, limits)
				require.NoError(t, err)
				oldTrust := certificate.Trust{Mode: certificate.TrustDirectKey, CAID: caID, MirrorID: oldID, LogNumber: 1,
					CAPublic: caSigner.Public(), MirrorPublic: oldSigner.Public(), Now: now,
					Revocation: certificate.RevocationByPolicyNotRequired, Limits: limits}
				_, err = certificate.VerifyStandalone(der, oldTrust)
				require.NoError(t, err, "negative corpus must first have valid signatures and inclusion")
				if scenario == "bad-signature" {
					proof.Signatures[1].Signature[0] ^= 1
					der, err = certificate.Assemble(payloads[index], proof, limits)
					require.NoError(t, err)
				}
				if scenario != "not-stored" {
					_, err = journal.SaveCompletedCertificate([32]byte{byte(index + 1)}, uint64(1)<<48|index, der, limits.MaxCertificateBytes)
					require.NoError(t, err)
				}
				currentTrust := oldTrust
				currentTrust.MirrorID, currentTrust.MirrorPublic = currentID, currentSigner.Public()
				// No signing dependencies are supplied to this unit-level read path.
				// Application construction is covered by the real CA integration recipe.
				reader := &Issuer{journal: journal, trust: currentTrust}
				checkedIndex := index
				if scenario == "wrong-index" {
					checkedIndex++
				}
				recovered, err := reader.validateStoredCompleted(t.Context(), der, payloads[index], checkedIndex, now)
				if scenario == "covered" {
					require.NoError(t, err)
					require.Equal(t, der, recovered)
					_, err = certificate.VerifyStandalone(der, currentTrust)
					require.Error(t, err, "historical retrieval does not grant current client trust")
				} else {
					require.ErrorIs(t, err, ErrInvalid)
				}
				state, err := journal.State()
				require.NoError(t, err)
				require.Equal(t, uint64(2), state.Size)
			})
		}
	}
}

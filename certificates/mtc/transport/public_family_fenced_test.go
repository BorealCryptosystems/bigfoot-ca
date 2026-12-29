// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/mirror"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/stretchr/testify/require"
)

// This exercises the real mirror and authenticated service. The six CA
// effect identifiers are component inputs; their durable CA confirmation is
// separately exercised by the shared-authority integration campaign.
func TestFencedMirrorFamilyPublication(t *testing.T) {
	pool, server, foreign, authorized := testTLS(t)
	caKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	ca, err := cosign.NewSigner("oid/1.3.6.1.4.1.32473.1", caKey)
	require.NoError(t, err)
	mirrorKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	signer, err := cosign.NewSigner("oid/1.3.6.1.4.1.32473.2", mirrorKey)
	require.NoError(t, err)
	dir := t.TempDir()
	open := func() *mirror.Family {
		f, err := mirror.OpenFencedFamily(filepath.Join(dir, "log.db"), filepath.Join(dir, "state.db"),
			"oid/1.3.6.1.4.1.32473.1.0.1", ca.PublicName(), ca.Public(), signer, 3, 1, 1)
		require.NoError(t, err)
		return f
	}
	family := open()
	defer func() { require.NoError(t, family.Close()) }()
	public, err := NewPublicMirrorFamilyDistribution(family, 65535, 2, time.Hour, "/mirror")
	require.NoError(t, err)
	handler, err := NewFencedMirrorFamilyHandler(family, RoleFingerprints{
		Guard: sha256.Sum256(foreign.Certificate[0]), Mirror: sha256.Sum256(authorized.Certificate[0]),
	}, Limits{MaxBodyBytes: 65535, MaxConcurrent: 2}, public)
	require.NoError(t, err)
	connect := serveFencedFamily(t, handler, pool, server)
	rpc := connect(authorized)
	ctx := context.Background()
	query := func(p *PublicMirrorFamilyDistribution, origin, resource string, code int, expected []byte) {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/mirror/%x/%s", sha256.Sum256([]byte(origin)), resource), nil)
		w := httptest.NewRecorder()
		p.Handler().ServeHTTP(w, r)
		require.Equal(t, code, w.Code)
		if expected != nil {
			require.Equal(t, expected, w.Body.Bytes())
		}
	}
	var historical []mirror.PublicPrefix
	for number := uint16(1); number <= 2; number++ {
		origin := fmt.Sprintf("oid/1.3.6.1.4.1.32473.1.0.%d", number)
		client := MirrorClient{RPC: rpc, LogNumber: number, Origin: origin, PublicKey: signer.Public()}
		entry, err := merkle.MarshalLogEntry(merkle.LogEntry{Type: 1, Data: []byte{byte(number)}})
		require.NoError(t, err)
		candidate := checkpoint.Candidate{State: checkpoint.State{Origin: origin, Size: 1, Root: merkle.LeafHash(entry)}, PreviousRoot: merkle.EmptyHash()}
		caSig, err := ca.Sign(origin, uint64(time.Now().Unix()-2), 0, 1, candidate.Root)
		require.NoError(t, err)
		records := []ledger.Record{{RequestID: [32]byte{byte(number)}, Wire: entry}}
		digest, err := mirror.ApplyDigest(candidate, records, nil, caSig)
		require.NoError(t, err)
		mirrorSig, err := client.ApplyFenced(ctx, effect.Claim{Generation: 1, ID: [32]byte{byte(number)}, Digest: digest, Kind: mirror.ApplyEffectKind}, candidate, records, nil, caSig)
		require.NoError(t, err)
		proof := effect.PublicCheckpointProof{Version: 3, Candidate: candidate}
		proof.CandidateID, err = candidate.ID()
		require.NoError(t, err)
		proof.CASignatureDigest, err = cosign.SignatureDigest(caSig)
		require.NoError(t, err)
		proof.MirrorSignatureDigest, err = cosign.SignatureDigest(mirrorSig)
		require.NoError(t, err)
		for i := range proof.EffectIDs {
			proof.EffectIDs[i][0] = byte(10 + i)
		}
		_, note, err := checkpointNote(candidate.State, caSig, mirrorSig, ca.Public(), signer.Public())
		require.NoError(t, err)
		claim, err := effect.PublicPromotionClaim(1, effect.PublicMirrorPromotionKind, proof, note)
		require.NoError(t, err)
		var promoted fencedPublicPromotionResponse
		_, err = rpc.call(ctx, http.MethodPost, client.fencedPath("public/promote"), fencedPublicPromotionRequest{
			Version: fencedRPCVersion, Claim: claim, Proof: proof, Note: note,
		}, &promoted)
		require.NoError(t, err)
		query(public, origin, "checkpoint", http.StatusServiceUnavailable, nil)
		require.Error(t, client.restorePublicFenced(ctx, proof, []byte("wrong completed result"), nil))
		query(public, origin, "checkpoint", http.StatusServiceUnavailable, nil)
		require.NoError(t, client.restorePublicFenced(ctx, proof, promoted.Result, nil))
		query(public, origin, "checkpoint", http.StatusOK, note)
		reader, err := family.Reader(number)
		require.NoError(t, err)
		prefix, found, err := reader.PublicPrefix()
		require.NoError(t, err)
		require.True(t, found)
		require.Equal(t, promoted.PromotedAt, prefix.PromotedAt.UTC())
		log, err := family.Log(number)
		require.NoError(t, err)
		publication, err := log.Publication()
		require.NoError(t, err)
		forged := prefix
		forged.PromotedAt = forged.PromotedAt.Add(-time.Second)
		require.ErrorIs(t, publication.CommitPublicPrefix(ctx, proof, promoted.Result, forged), effect.ErrConflict)
		forged.Refreshed = true
		require.ErrorIs(t, publication.CommitPublicPrefix(ctx, proof, promoted.Result, forged), effect.ErrConflict)
		require.NoError(t, client.restorePublicFenced(ctx, proof, promoted.Result, nil))
		repeated, _, err := reader.PublicPrefix()
		require.NoError(t, err)
		require.Equal(t, prefix, repeated)
		if number == 2 {
			renewedCA, err := ca.Sign(origin, uint64(time.Now().Unix()), 0, 1, candidate.Root)
			require.NoError(t, err)
			renewedDigest, err := cosign.SignatureDigest(renewedCA)
			require.NoError(t, err)
			refresh := effect.PublicRefresh{Proof: proof, Period: int64(renewedCA.Timestamp), CASignatureDigest: renewedDigest}
			refreshClaim, err := refresh.Claim(1, effect.PublicMirrorRefreshKind)
			require.NoError(t, err)
			var renewed cosign.Signature
			_, err = rpc.call(ctx, http.MethodPost, client.fencedPath("public/refresh"), publicRefreshRequest{
				Version: fencedRPCVersion, Claim: refreshClaim, Refresh: refresh, CA: renewedCA,
			}, &renewed)
			require.NoError(t, err)
			pair := confirmedRefresh{Claim: refreshClaim, Period: refresh.Period, CA: renewedCA, Mirror: renewed}
			require.NoError(t, client.restorePublicFenced(ctx, proof, promoted.Result, &pair))
			prefix, found, err = reader.PublicPrefix()
			require.NoError(t, err)
			require.True(t, found)
			require.True(t, prefix.Refreshed)
			require.NoError(t, client.restorePublicFenced(ctx, proof, promoted.Result, nil))
			repeated, _, err = reader.PublicPrefix()
			require.NoError(t, err)
			require.Equal(t, prefix, repeated, "base receipt cannot replace renewed signatures")
		}
		historical = append(historical, prefix)
	}
	require.Error(t, public.Promote(ctx), "ordinary promotion must not bypass CA confirmation")
	require.NoError(t, family.Close())
	family = open()
	public, err = NewPublicMirrorFamilyDistribution(family, 65535, 2, time.Hour, "/mirror")
	require.NoError(t, err)
	for i, prior := range historical {
		reader, err := family.Reader(uint16(i + 1))
		require.NoError(t, err)
		prefix, found, err := reader.PublicPrefix()
		require.NoError(t, err)
		require.True(t, found)
		require.Equal(t, prior, prefix)
		query(public, prefix.State.Origin, "checkpoint", http.StatusOK, prefix.Note)
	}
}

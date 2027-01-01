// Copyright 2027 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/stretchr/testify/require"
)

// Both N2 and N2' are valid extensions of H1. Only N2 was used by the
// publisher to verify the two retained roots. A later local advance to N3
// at the publisher must not allow N3 to inherit the approval either.
func TestGenerationDelegatedTargetBinding(t *testing.T) {
	ctx := t.Context()
	pool, serverCert, allowed, _ := testTLS(t)
	server := httptest.NewUnstartedServer(nil)
	defer server.Close()
	origin := "https://" + server.Listener.Addr().String()
	d, _, approval, _, _ := generationTransportDocument(t, origin, serverCert.Leaf)
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	d.Instance.CAPublic = key.Public().(*mldsa.PublicKey).Bytes()
	d.Cosigners[0].Public = d.Instance.CAPublic
	id, err := d.Instance.Identity()
	require.NoError(t, err)
	d.PolicyVersion = 2
	d.Continuity = &truststate.ContinuityPolicy{Sources: []string{"trusted-update", "c2sp-private"}, AllowBootstrap: true, MaxAgeSeconds: 120}
	tree, err := merkle.NewTree([][]byte{[]byte("one"), []byte("two"), []byte("three")}, 3)
	require.NoError(t, err)
	fork, err := merkle.NewTree([][]byte{[]byte("one"), []byte("different")}, 2)
	require.NoError(t, err)
	signed := func(tree *merkle.Tree, size, from uint64, paths bool) truststate.GenerationLogEvidence {
		t.Helper()
		root, err := tree.SubtreeHash(0, size)
		require.NoError(t, err)
		name, err := certificate.Name(d.Instance.CAID)
		require.NoError(t, err)
		signer, err := cosign.NewSigner(name, key)
		require.NoError(t, err)
		log, err := certificate.LogOrigin(d.Instance.CAID, 1)
		require.NoError(t, err)
		sig, err := signer.Sign(log, uint64(time.Now().Unix()), 0, size, root)
		require.NoError(t, err)
		line, err := signer.NoteLine(sig)
		require.NoError(t, err)
		text, err := cosign.NoteText(log, size, root)
		require.NoError(t, err)
		notes := []truststate.GenerationCheckpointEvidence{{ID: d.Instance.CAID, Note: append(append(text, '\n'), line...)}}
		e := truststate.GenerationLogEvidence{Number: 1, Size: size, Root: root, Cosigners: notes}
		if from != 0 {
			e.PreviousConsistency, err = tree.ConsistencyProof(0, from, size)
			require.NoError(t, err)
		}
		if paths {
			for _, sub := range d.Logs[0].Retained[0].Subtrees {
				path, err := tree.ConsistencyProof(sub.Start, sub.End, size)
				require.NoError(t, err)
				e.Subtrees = append(e.Subtrees, truststate.GenerationSubtreeEvidence{Landmark: 1, Start: sub.Start, End: sub.End, Consistency: path})
			}
		}
		return e
	}
	local := signed(tree, 2, 0, true)
	d.Logs[0].ValidatedCheckpointV1 = &truststate.GenerationHead{Log: 1, Size: 2, Root: local.Root}
	payload, err := truststate.EncodeTrustGenerationV1(d, time.Now(), 1<<20)
	require.NoError(t, err)
	approval.Digest = sha256.Sum256(payload)
	approval.PolicyVersion = d.PolicyVersion
	encode := func(input any) []byte {
		t.Helper()
		data, err := json.Marshal(input)
		require.NoError(t, err)
		return data
	}
	wire := func(log truststate.GenerationLogEvidence, version uint64) []byte {
		return encode(truststate.GenerationEvidenceV1{FormatVersion: 1, Instance: id, PolicyVersion: version, Digest: approval.Digest, Logs: []truststate.GenerationLogEvidence{log}})
	}
	src := generationTransportStore(t, d.Instance)
	_, err = src.PrepareGenerationForPublication(ctx, payload, approval, wire(signed(tree, 3, 0, true), 2), serverCert.Certificate[0], time.Now())
	require.ErrorIs(t, err, truststate.ErrContinuityProof)
	prepared, err := src.PrepareGenerationForPublication(ctx, payload, approval, wire(local, 2), serverCert.Certificate[0], time.Now())
	require.NoError(t, err)
	_, err = src.ApplyGeneration(ctx, prepared, time.Now())
	require.NoError(t, err)
	view, err := src.OpenVerifier(ctx, 1, nil, time.Now())
	require.NoError(t, err)
	live := truststate.GenerationLiveEvidenceV1{FormatVersion: 1, Source: "c2sp-private", Instance: id, PolicyVersion: 2, Digest: approval.Digest, Landmark: d.Logs[0].Retained[0], Log: signed(tree, 3, 2, true)}
	_, err = view.AcquireSubtree(ctx, encode(live), time.Minute, 0, time.Now())
	require.NoError(t, err)
	srcHeads, err := src.ExportGenerationHeads(ctx)
	require.NoError(t, err)
	require.Equal(t, uint64(3), srcHeads.Heads[0].Size)
	service := GenerationService{Origin: origin, CertificateDER: serverCert.Certificate[0], MaxResponseBytes: 1 << 20}
	server.Config.Handler, err = NewPrivateGenerationTrustUpdateHandler(src, service, sha256.Sum256(allowed.Certificate[0]), Limits{MaxBodyBytes: 1 << 20, MaxConcurrent: 4})
	require.NoError(t, err)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{serverCert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool}
	server.StartTLS()
	rpc, err := NewClient(origin, &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{allowed}}, ClientOptions{Timeout: 300 * time.Second, MaxRequestBytes: 1 << 20, MaxResponseBytes: 1 << 20})
	require.NoError(t, err)
	defer rpc.CloseIdleConnections()
	for _, mode := range []string{"active", "frozen"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			dst := generationTransportStore(t, d.Instance)
			client := GenerationUpdateClient{RPC: rpc, Store: dst}
			old := d
			old.PolicyVersion, old.Logs, old.Distribution = 1, nil, "files"
			old.Validation = truststate.GenerationValidation{Mode: "local"}
			old.Continuity = &truststate.ContinuityPolicy{Sources: []string{"files"}, MaxAgeSeconds: 120, AllowBootstrap: true}
			raw, err := truststate.EncodeTrustGenerationV1(old, time.Now(), 1<<20)
			require.NoError(t, err)
			approve := truststate.TrustTransitionApproval{PolicyVersion: 1, Validation: old.Validation, Digest: sha256.Sum256(raw)}
			prep, err := dst.PrepareLocalGeneration(ctx, raw, approve, nil, time.Now())
			require.NoError(t, err)
			_, err = dst.ApplyGeneration(ctx, prep, time.Now())
			require.NoError(t, err)
			view, err := dst.OpenVerifier(ctx, 1, nil, time.Now())
			require.NoError(t, err)
			h := truststate.GenerationLiveEvidenceV1{FormatVersion: 1, Source: "files", Instance: id, PolicyVersion: 1, Digest: approve.Digest, Log: signed(tree, 1, 0, false)}
			require.NoError(t, view.SubmitCheckpoint(ctx, encode(h)))
			valid := wire(signed(tree, 2, 1, false), 2)
			if mode == "frozen" {
				other, err := merkle.NewTree([][]byte{[]byte("different")}, 1)
				require.NoError(t, err)
				h.Log = signed(other, 1, 0, false)
				require.ErrorIs(t, view.SubmitCheckpoint(ctx, encode(h)), truststate.ErrDivergence)
				_, err = client.Fetch(ctx, approval, valid)
				require.Error(t, err)
				_, err = dst.PendingConflict(ctx, 1)
				require.NoError(t, err)
				return
			}
			wrong := signed(tree, 2, 1, false)
			wrong.Number = 2
			for _, bad := range [][]byte{wire(signed(fork, 2, 1, false), 2), wire(signed(tree, 3, 1, false), 2), wire(wrong, 2), wire(signed(tree, 2, 1, false), 1)} {
				p, err := client.Fetch(ctx, approval, bad)
				require.Error(t, err)
				require.Nil(t, p)
				state, err := dst.ExportGenerationHeads(ctx)
				require.NoError(t, err)
				require.Equal(t, uint64(1), state.PolicyVersion)
				require.Equal(t, h.Log.Root, state.Heads[0].Root)
			}
			prep, err = client.Fetch(ctx, approval, valid)
			require.NoError(t, err)
			_, err = dst.ApplyGeneration(ctx, prep, time.Now())
			require.NoError(t, err)
			state, err := dst.ExportGenerationHeads(ctx)
			require.NoError(t, err)
			require.Equal(t, uint64(2), state.PolicyVersion)
			require.Equal(t, []truststate.GenerationHead{*d.Logs[0].ValidatedCheckpointV1}, state.Heads)
		})
	}
}

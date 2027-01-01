// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package transport_test

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/mirror"
	. "github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/stretchr/testify/require"
)

// The caller supplies the real journal, view, mirror and worker output.
// Public handlers serve those components; the CRL is an actual signed DER
// file served by Go's file server, not a simulated authority response.
func checkGenerationPublicDistribution(t *testing.T, source PrivateDistribution, replica *mirror.Replica, caKey *mldsa.PrivateKey, relativeDER []byte, signers ...*cosign.Signer) {
	t.Helper()
	now := time.Now().UTC()
	public, err := NewPublicDistribution(source, time.Hour, "/ca")
	require.NoError(t, err)
	require.NoError(t, public.Promote(t.Context()))
	publicMirror, err := NewPublicMirrorDistribution(replica, 1<<20, 2, time.Hour, "/mirror")
	require.NoError(t, err)
	require.NoError(t, publicMirror.Promote(t.Context()))
	dir := t.TempDir()
	mux := http.NewServeMux()
	var caProbe, mirrorProbe c2spProbe
	mux.Handle("/ca/", caProbe.observe(public.Handler()))
	mux.Handle("/mirror/", mirrorProbe.observe(publicMirror.Handler()))
	mux.Handle("/status/", http.StripPrefix("/status/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/pkix-crl")
		http.FileServer(http.Dir(dir)).ServeHTTP(w, r)
	})))
	server := httptest.NewUnstartedServer(mux)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	server.StartTLS()
	defer server.Close()
	rootDER, root, rootKey := PKIXRootFixture(t, now)
	name, err := certificate.IssuerName(source.CAID)
	require.NoError(t, err)
	capability, err := certificate.EncodeMTCACapability(1, 4)
	require.NoError(t, err)
	prefix, err := asn1.MarshalWithParams(server.URL+"/ca", "ia5")
	require.NoError(t, err)
	prefixes, err := asn1.Marshal(asn1.RawValue{Tag: asn1.TagSequence, IsCompound: true, Bytes: prefix})
	require.NoError(t, err)
	caDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(8), RawSubject: name, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		SubjectKeyId: source.CAID,
		ExtraExtensions: []pkix.Extension{
			{Id: mtc.CertificationAuthoritySHA256OID(), Critical: true, Value: capability},
			{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 64829, 2, 2}, Value: prefixes},
		},
	}, root, caKey.Public(), rootKey)
	require.NoError(t, err)
	issuer, err := x509.ParseCertificate(caDER)
	require.NoError(t, err)
	writeCRL := func(number int64, next time.Time, entries []x509.RevocationListEntry) {
		t.Helper()
		der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
			Number: big.NewInt(number), ThisUpdate: now.Add(-time.Minute), NextUpdate: next,
			RevokedCertificateEntries: entries,
		}, issuer, caKey)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(dir, "current.crl"), der, 0600))
	}
	writeCRL(1, now.Add(30*time.Minute), nil)
	document := truststate.TrustGenerationV1{
		FormatVersion: 1,
		Instance: truststate.TrustInstancePin{FormatVersion: 1, AuthorityID: "public-network-test",
			CAID: source.CAID, CAAlgorithm: "ML-DSA-44", CAPublic: source.CAPublic.Bytes(), MerkleAlgorithm: "RFC9162-SHA256"},
		PolicyVersion: 1, ExpiresAt: now.Add(time.Hour).Unix(), Distribution: "c2sp-public",
		Validation: truststate.GenerationValidation{Mode: "local"}, LogRange: truststate.GenerationLogRange{First: 1, Last: 1},
		Cosigners: []truststate.GenerationCosigner{
			{ID: source.CAID, Role: "issuer", Algorithm: "ML-DSA-44", Public: source.CAPublic.Bytes(), Required: true},
			{ID: source.MirrorID, Role: "mirror", Algorithm: "ML-DSA-44", Public: source.MirrorPublic.Bytes(), Required: true},
		},
		Public: &truststate.GenerationPublicTransport{CAPrefixURL: server.URL + "/ca", MirrorPrefixURL: server.URL + "/mirror",
			CRLURL: server.URL + "/status/current.crl", TransportRootsDER: [][]byte{server.Certificate().Raw}},
		MinimumValid: 2, Revocation: "crl", MaxCRLBytes: 1 << 20, MaxCRLEntries: 10,
		Mode: certificate.TrustPKIX, CACertificateDER: caDER, RootsDER: [][]byte{rootDER},
		Purpose: x509.ExtKeyUsageServerAuth, DNSName: "example.test",
		MaxChainCertificates: 3, MaxChainBytes: 256 << 10, MaxNameWork: 10000, MaxPolicyWork: 10000,
		Limits: certificate.DefaultLimits(),
	}
	storeDir := t.TempDir()
	state, err := truststate.OpenGenerationFilesForBootstrap(t.Context(), filepath.Join(storeDir, "configuration"),
		filepath.Join(storeDir, "anchor"), document.Instance, 1<<20, time.Second)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, state.Close()) })
	apply := func() {
		t.Helper()
		wire, err := truststate.EncodeTrustGenerationV1(document, time.Now().UTC(), 1<<20)
		require.NoError(t, err)
		prepared, err := state.PrepareLocalGeneration(t.Context(), wire, truststate.TrustTransitionApproval{
			PolicyVersion: document.PolicyVersion, Digest: sha256.Sum256(wire), Validation: document.Validation,
		}, nil, time.Now().UTC())
		require.NoError(t, err)
		_, err = state.ApplyGeneration(t.Context(), prepared, time.Now().UTC())
		require.NoError(t, err)
	}
	apply()
	client := GenerationPublicClient{State: state.GenerationStore, LogNumber: 1, Timeout: 300 * time.Second,
		Limits: GenerationDistributionLimits{MaxCheckpointBytes: 65536, MaxLandmarkBytes: 8192,
			MaxActiveLandmarks: 8, MaxTileRequests: 20, MaxPolicyBytes: 1 << 20,
			MaxEntryBundleBytes: 65536, MaxCheckpointAge: time.Hour, MaxFutureSkew: time.Minute}}
	view, err := client.OpenTrust(t.Context())
	require.NoError(t, err)
	live, err := client.FetchTrustedSubtree(t.Context(), 2)
	require.NoError(t, err)
	leaf, err := live.VerifyRelative(t.Context(), relativeDER, time.Now().UTC())
	require.NoError(t, err)
	_, err = live.VerifyStandalone(t.Context(), relativeDER, time.Now().UTC())
	require.NoError(t, err)
	heads, err := state.ExportGenerationHeads(t.Context())
	require.NoError(t, err)
	require.Len(t, heads.Heads, 1)
	require.Equal(t, uint64(3), heads.Heads[0].Size)
	snapshot, err := state.ReadGeneration(t.Context(), time.Now().UTC())
	require.NoError(t, err)
	require.Empty(t, snapshot.Document.Logs)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = client.FetchTrustedSubtree(ctx, 2)
	require.ErrorIs(t, err, context.Canceled)
	for _, mutate := range []func(*GenerationPublicClient){
		func(c *GenerationPublicClient) { c.Limits.MaxEntryBundleBytes = 1 },
		func(c *GenerationPublicClient) { c.Limits.MaxEntryBundleBytes = 1<<63 - 1 },
		func(c *GenerationPublicClient) { c.LogNumber = 2 },
	} {
		bad := client
		mutate(&bad)
		_, err = bad.FetchTrustedSubtree(t.Context(), 2)
		require.Error(t, err)
	}
	for _, scenario := range []string{"same_note_fork", "distinct_fork", "above_head", "optional_invalid_fork", "optional_invalid_ca", "public_age", "local_deadline", "stale_ca_mirror_unavailable", "tile_prefix_conflict"} {
		t.Run("continuity/"+scenario, func(t *testing.T) {
			dir := t.TempDir()
			generation, err := truststate.OpenGenerationFilesForBootstrap(t.Context(), filepath.Join(dir, "configuration"), filepath.Join(dir, "anchor"), document.Instance, 1<<20, time.Second)
			require.NoError(t, err)
			defer func() {
				if generation != nil {
					require.NoError(t, generation.Close())
				}
			}()
			policy := document
			var optional *cosign.Signer
			if scenario == "optional_invalid_fork" || scenario == "optional_invalid_ca" {
				id := append([]byte(nil), source.MirrorID...)
				id[len(id)-1]++
				name, e := certificate.Name(id)
				require.NoError(t, e)
				key, e := mldsa.GenerateKey(mldsa.MLDSA44())
				require.NoError(t, e)
				optional, e = cosign.NewSigner(name, key)
				require.NoError(t, e)
				policy.Cosigners = append(policy.Cosigners, truststate.GenerationCosigner{ID: id, Role: "witness", Algorithm: "ML-DSA-44", Public: optional.Public().Bytes()})
				policy.Limits.MaxCosignatures = 3
			}
			policy.Continuity = &truststate.ContinuityPolicy{Sources: []string{"c2sp-public"}, AllowBootstrap: true, MaxAgeSeconds: 3600, FutureSkewSeconds: 60}
			if scenario == "tile_prefix_conflict" {
				policy.Continuity.Sources = append(policy.Continuity.Sources, "files")
			}
			wire, err := truststate.EncodeTrustGenerationV1(policy, time.Now(), 1<<20)
			require.NoError(t, err)
			prepared, err := generation.PrepareLocalGeneration(t.Context(), wire, truststate.TrustTransitionApproval{PolicyVersion: 1, Digest: sha256.Sum256(wire), Validation: policy.Validation}, nil, time.Now())
			require.NoError(t, err)
			_, err = generation.ApplyGeneration(t.Context(), prepared, time.Now())
			require.NoError(t, err)
			active := client
			active.State = generation.GenerationStore
			if scenario == "tile_prefix_conflict" {
				// The input head is a power of two. Its path alone cannot
				// establish the honest prefix. The authenticated tile can.
				view, e := active.OpenTrust(t.Context())
				require.NoError(t, e)
				badRoot := merkle.LeafHash([]byte("other prefix"))
				note := signedC2SPTarget(t, source.CAID, 2, badRoot, signers...)
				evidence, e := ReadCheckpointVotesForTest(t.Context(), DistributionClient{LogNumber: 1}, view, note, active.Limits)
				require.NoError(t, e)
				instance, _ := view.CapturedHead()
				payload, e := json.Marshal(truststate.GenerationLiveEvidenceV1{
					FormatVersion: 1, Source: "files", Instance: instance, PolicyVersion: policy.PolicyVersion,
					Digest: sha256.Sum256(wire), Log: evidence,
				})
				require.NoError(t, e)
				require.NoError(t, view.SubmitCheckpoint(t.Context(), payload))
				active.Limits.MaxEntryBundleBytes = 1
				refused, e := active.FetchTrustedSubtree(t.Context(), 2)
				require.ErrorIs(t, e, truststate.ErrDivergence)
				require.Nil(t, refused)
				conflict, e := generation.PendingConflict(t.Context(), 1)
				require.NoError(t, e)
				require.Equal(t, truststate.GenerationHead{Log: 1, Size: 2, Root: badRoot}, conflict.Resume)
				c := conflict.Conflict
				require.Equal(t, uint64(2), c.Size)
				require.Equal(t, uint64(3), c.SecondSize)
				require.Equal(t, badRoot, c.First)
				require.NotEqual(t, badRoot, c.Derived)
				require.Equal(t, heads.Heads[0].Root, c.Second)
				path, e := c.PrefixPath()
				require.NoError(t, e)
				require.True(t, merkle.VerifyConsistency(c.SecondSize, 0, c.Size, path, c.Derived, c.Second))
				return
			}
			live, err := active.FetchTrustedSubtree(t.Context(), 2)
			require.NoError(t, err)
			_, err = live.VerifyRelative(t.Context(), relativeDER, time.Now())
			require.NoError(t, err)
			// Distinct authenticated sizes may be a race. Equal-size
			// authenticated disagreement must suspend this journal.
			defer caProbe.note.Store(nil)
			defer mirrorProbe.note.Store(nil)
			older := signedC2SPTarget(t, source.CAID, 1, merkle.LeafHash([]byte("first")), signers...)
			fork := signedC2SPTarget(t, source.CAID, 3, merkle.LeafHash([]byte("conflicting root")), signers...)
			check := func(want error) {
				t.Helper()
				caBefore, mirrorBefore := caProbe.checkpoints.Load(), mirrorProbe.checkpoints.Load()
				caReads, mirrorReads := caProbe.data.Load(), mirrorProbe.data.Load()
				_, err := active.FetchTrustedSubtree(t.Context(), 0)
				require.ErrorIs(t, err, want)
				require.Greater(t, caProbe.checkpoints.Load(), caBefore)
				if scenario == "same_note_fork" || scenario == "stale_ca_mirror_unavailable" {
					require.Equal(t, mirrorBefore, mirrorProbe.checkpoints.Load(), "a CA contradiction must stop before contacting the mirror")
				} else {
					require.Greater(t, mirrorProbe.checkpoints.Load(), mirrorBefore)
				}
				require.Equal(t, caReads, caProbe.data.Load())
				require.Equal(t, mirrorReads, mirrorProbe.data.Load())
			}
			if scenario == "local_deadline" {
				view, err := active.OpenTrust(t.Context())
				require.NoError(t, err)
				expired, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Minute))
				defer cancel()
				err = CompareCheckpointResponsesForTest(expired, DistributionClient{LogNumber: 1}, view, fork, older, active.Limits)
				require.ErrorIs(t, err, context.DeadlineExceeded)
				require.NotErrorIs(t, err, ErrRemote)

				// Two independently rejected notes must preserve both bounded reasons.
				truncated := fork[:len(fork)-1]
				unsignedMirror := signedC2SPTarget(t, source.CAID, 1, merkle.LeafHash([]byte("first")), signers[0])
				caProbe.note.Store(&truncated)
				mirrorProbe.note.Store(&unsignedMirror)
				_, err = active.FetchTrustedSubtree(t.Context(), 0)
				require.ErrorIs(t, err, ErrRemote)
				require.ErrorContains(t, err, "CA: "+ErrRemote.Error()+": malformed checkpoint signature block")
				require.ErrorContains(t, err, "mirror: "+ErrRemote.Error()+": missing required checkpoint signer")

				// Measure the two reads, then cancel at the first check after them.
				reader := DistributionClient{LogNumber: 1}
				base, cancel := context.WithCancel(t.Context())
				defer cancel()
				meter := &voteReadContext{Context: base}
				_, a := ReadCheckpointVotesForTest(meter, reader, view, truncated, active.Limits)
				_, b := ReadCheckpointVotesForTest(meter, reader, view, unsignedMirror, active.Limits)
				require.ErrorContains(t, a, "malformed checkpoint signature block")
				require.ErrorContains(t, b, "missing required checkpoint signer")
				last := meter.checks.Load() + 1
				stop := &voteReadContext{Context: base, cancel: cancel, at: last}
				err = CompareCheckpointResponsesForTest(stop, reader, view, truncated, unsignedMirror, active.Limits)
				require.Equal(t, last, stop.checks.Load())
				require.ErrorIs(t, err, context.Canceled)
				require.NotErrorIs(t, err, ErrRemote)
				require.NoError(t, live.Current(t.Context(), time.Now()))
				return
			}
			if scenario == "public_age" {
				view, e := active.OpenTrust(t.Context())
				require.NoError(t, e)
				checkVoteBoundaries(t, view, "c2sp-public", source.CAID, heads.Heads[0].Root, active.Limits, signers...)
				stamp, until := shortObservation(&active.Limits)
				current := signedAtC2SP(t, stamp, source.CAID, 3, heads.Heads[0].Root, signers...)
				caProbe.note.Store(&current)
				mirrorProbe.note.Store(&current)
				// The exact checkpoint and subtree are accepted before expiry.
				accepted, e := active.DelayedPublicForTest(t.Context(), 2, time.Time{})
				require.NoError(t, e)
				require.NotNil(t, accepted)
				reads := caProbe.data.Load() + mirrorProbe.data.Load()
				denied, e := active.DelayedPublicForTest(t.Context(), 2, until)
				require.ErrorIs(t, e, truststate.ErrState)
				require.Nil(t, denied)
				require.Greater(t, caProbe.data.Load()+mirrorProbe.data.Load(), reads)
				require.NoError(t, view.Current(t.Context(), time.Now()))
			}
			if scenario == "distinct_fork" {
				mirrorProbe.note.Store(&older)
				check(ErrRemote)
				require.NoError(t, live.Current(t.Context(), time.Now()))
				caProbe.note.Store(&older)
				// The same signed bytes and quorum must cross the admission
				// boundary on both origins before any Merkle metadata is read.
				limit := active.Limits.MaxPolicyBytes
				active.Limits.MaxPolicyBytes = 2*policy.MinimumValid*len(older) - 1
				check(ErrRemote)
				active.Limits.MaxPolicyBytes++
				check(truststate.ErrOlderCheckpoint)
				active.Limits.MaxPolicyBytes = limit
				check(truststate.ErrOlderCheckpoint)
				require.NoError(t, live.Current(t.Context(), time.Now()))
				caProbe.note.Store(nil)
				mirrorProbe.note.Store(&fork)
			} else if scenario == "stale_ca_mirror_unavailable" {
				expiredFork := signedAtC2SP(t, uint64(time.Now().Unix()-7200), source.CAID, 3, merkle.LeafHash([]byte("stale CA root")), signers...)
				caProbe.note.Store(&expiredFork)
				mirrorProbe.unavailable.Store(true)
				defer mirrorProbe.unavailable.Store(false)
			} else if scenario == "same_note_fork" {
				caProbe.note.Store(&fork)
				mirrorProbe.note.Store(&fork)
			} else {
				left := signedC2SPTarget(t, source.CAID, 4, merkle.LeafHash([]byte("issuer root above H")), signers...)
				right := signedC2SPTarget(t, source.CAID, 4, merkle.LeafHash([]byte("mirror root above H")), signers...)
				if optional != nil {
					right = signedC2SPTarget(t, source.CAID, 4, merkle.LeafHash([]byte("mirror root above H")), signers[0], signers[1], optional)
					// Mutate only a base64 digit inside the optional signature.
					i := len(right) - 16
					if right[i] == 'A' {
						right[i] = 'B'
					} else {
						right[i] = 'A'
					}
					origin, e := certificate.LogOrigin(source.CAID, 1)
					require.NoError(t, e)
					_, _, e = cosign.ParseCheckpointNote(right, origin, optional.PublicName(), optional.Public())
					require.ErrorIs(t, e, cosign.ErrRejectedVote)
				}
				if scenario == "optional_invalid_ca" {
					left, right = right, left
				}
				caProbe.note.Store(&left)
				mirrorProbe.note.Store(&right)
			}
			heads, err := generation.ExportGenerationHeads(t.Context())
			require.NoError(t, err)
			require.Len(t, heads.Heads, 1)
			require.Equal(t, uint64(3), heads.Heads[0].Size)
			if scenario == "public_age" {
				stamp, until := shortObservation(&active.Limits)
				left := signedAtC2SP(t, stamp, source.CAID, 4, merkle.LeafHash([]byte("A")), signers...)
				right := signedAtC2SP(t, stamp, source.CAID, 4, merkle.LeafHash([]byte("B")), signers...)
				caProbe.note.Store(&left)
				mirrorProbe.note.Store(&right)
				reads := caProbe.data.Load() + mirrorProbe.data.Load()
				denied, e := active.DelayedPublicForTest(t.Context(), 0, until)
				require.ErrorIs(t, e, truststate.ErrDivergence)
				require.Nil(t, denied)
				require.Equal(t, reads, caProbe.data.Load()+mirrorProbe.data.Load())
			} else {
				check(truststate.ErrDivergence)
			}
			require.ErrorIs(t, live.Current(t.Context(), time.Now()), truststate.ErrDivergence)
			require.NoError(t, generation.Close())
			generation = nil
			reopened, err := truststate.OpenGenerationFilesForUse(t.Context(), filepath.Join(dir, "configuration"), filepath.Join(dir, "anchor"), document.Instance, 1<<20, time.Second)
			require.NoError(t, err)
			defer func() { require.NoError(t, reopened.Close()) }()
			active.State = reopened.GenerationStore
			_, err = active.OpenTrust(t.Context())
			require.ErrorIs(t, err, truststate.ErrDivergence)
		})
	}
	writeCRL(2, now.Add(30*time.Minute), []x509.RevocationListEntry{{SerialNumber: leaf.SerialNumber, RevocationTime: now.Add(-time.Second)}})
	updated, err := client.FetchTrustedSubtree(t.Context(), 2)
	require.NoError(t, err)
	_, err = updated.VerifyRelative(t.Context(), relativeDER, time.Now().UTC())
	require.Error(t, err, "fresh revocation ignored")
	require.ErrorIs(t, live.Current(t.Context(), time.Now().UTC()), truststate.ErrGenerationCRLChanged)
	require.ErrorIs(t, view.Current(t.Context(), time.Now().UTC()), truststate.ErrGenerationCRLChanged)
	writeCRL(1, now.Add(30*time.Minute), nil)
	_, err = client.OpenTrust(t.Context())
	require.Error(t, err, "CRL rollback accepted")
	writeCRL(3, now, nil)
	_, err = client.OpenTrust(t.Context())
	require.Error(t, err, "expired CRL accepted")
	writeCRL(3, now.Add(30*time.Minute), nil)
	document.PolicyVersion++
	document.Public.CAPrefixURL = server.URL + "/unadvertised"
	apply()
	_, err = client.OpenTrust(t.Context())
	require.Error(t, err, "unadvertised CA prefix accepted")
	document.PolicyVersion++
	document.Public.CAPrefixURL = server.URL + "/ca"
	witness, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	document.Cosigners = append(document.Cosigners, truststate.GenerationCosigner{ID: []byte{0x81, 0xfd, 0x59, 3},
		Role: "witness", Algorithm: "ML-DSA-44", Public: witness.Public().(*mldsa.PublicKey).Bytes(), Required: true})
	document.MinimumValid, document.Limits.MaxCosignatures = 3, 3
	apply()
	_, err = client.FetchTrustedSubtree(t.Context(), 2)
	require.Error(t, err, "public acquisition reduced quorum to two")
	require.ErrorIs(t, updated.Current(t.Context(), time.Now().UTC()), truststate.ErrGenerationChanged)
}

// The first pass records real checks made by both reads. The second pass
// cancels the caller without assuming a fixed number of storage operations.
type voteReadContext struct {
	context.Context
	checks atomic.Int64
	at     int64
	cancel context.CancelFunc
}

func (c *voteReadContext) Err() error {
	if c.checks.Add(1) == c.at {
		c.cancel()
	}
	return c.Context.Err()
}

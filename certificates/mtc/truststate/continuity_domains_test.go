// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package truststate

import (
	"crypto/x509"
	"fmt"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ldp"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/stretchr/testify/require"
)

// Each CA has the same public log name, authority name, size and signer
// identifiers. Only the actual keys, entries and approved policies differ.
func TestContinuityDomainsCadences(t *testing.T) {
	ctx := t.Context()
	readers := []*crossReader{newCrossReader(t, 9), newCrossReader(t, 9), newCrossReader(t, 9)}
	// Approve the exact endpoint in the same versioned generation.
	listener := httptest.NewTLSServer(nil)
	base := listener.URL + "/1/ldp"
	readers[0].doc.LDP.AllowedBaseURIs = []string{base}
	readers[0].doc.LDP.AllowedCIDRs = []string{"127.0.0.1/32", "::1/128"}
	readers[0].doc.LDP.TLSRootsDER = [][]byte{listener.Certificate().Raw}
	listener.Close()
	cadences := []time.Duration{5 * time.Minute, 15 * time.Minute, time.Hour}
	ages := []time.Duration{6 * time.Minute, 12 * time.Minute, 30 * time.Minute}
	skews := []time.Duration{0, time.Minute, 2 * time.Minute}
	for i, r := range readers {
		r.doc.PolicyVersion++
		r.doc.Continuity.MaxAgeSeconds = int(ages[i] / time.Second)
		r.doc.Continuity.FutureSkewSeconds = int(skews[i] / time.Second)
		r.doc.LDP.MaxFutureSkewSeconds = 3600
		r.install(t)
		r.advance(t, sourceFiles, 0, 3)
	}
	original := []*GenerationVerifier{readers[0].verifier(t), readers[1].verifier(t), readers[2].verifier(t)}
	for i, r := range readers {
		t.Run(cadences[i].String(), func(t *testing.T) {
			v := r.verifier(t)
			identity, head := v.CapturedHead()
			before := r.capture(t)
			for j, other := range readers {
				if j == i {
					continue
				}
				ov := original[j]
				foreign, foreignHead := ov.CapturedHead()
				require.Equal(t, r.doc.Instance.AuthorityID, other.doc.Instance.AuthorityID)
				require.Equal(t, r.doc.Instance.CAID, other.doc.Instance.CAID)
				require.Equal(t, head.Size, foreignHead.Size)
				require.Equal(t, head.Log, foreignHead.Log)
				require.NotEqual(t, head.Root, foreignHead.Root)
				require.NotEqual(t, identity, foreign)
				// The foreign packet is well formed. Even replacing its envelope
				// with local metadata cannot turn the other signers into this CA.
				foreignPacket := other.packet(t, ov, sourceLDP, 3, 5, 0)
				require.ErrorIs(t, r.submit(t, v, foreignPacket), ErrState)
				p := r.packet(t, v, sourceLDP, 3, 5, 0)
				outside := signedLDPCheckpoint(t, other.f, 5, p.Log.Root)
				p.Log.LDP = &outside
				require.ErrorIs(t, r.submit(t, v, p), ldp.ErrEncoding)
			}
			require.Equal(t, before, r.capture(t))
			check := func(age time.Duration, ok bool) {
				t.Helper()
				c := r.packet(t, v, sourceLDP, 3, 5, age)
				live, err := v.AcquireSubtree(ctx, crossBytes(t, c), 24*time.Hour, time.Hour, r.f.now)
				if ok {
					require.NoError(t, err)
					_, err = live.VerifyRelative(ctx, r.f.relative, time.Now())
					require.NoError(t, err)
				} else {
					require.ErrorIs(t, err, ldp.ErrEncoding)
					require.Nil(t, live)
					require.Equal(t, before, r.capture(t))
				}
			}
			check(-skews[i]-time.Second, false)
			check(ages[i], false)
			// Older responses remain unavailable when the selection cadence is
			// slower than policy. A fresh response then succeeds using the same path.
			check(cadences[i], cadences[i] < ages[i])
			if cadences[i] >= ages[i] {
				check(-skews[i], true)
			}
			r.checkHead(t, 5)
		})
	}
	// A real closed TLS endpoint is unavailable to one CA. The other
	// authorities continue to accept independently signed transitions.
	unavailable := readers[0]
	before := unavailable.capture(t)
	current, err := unavailable.store.ReadGeneration(ctx, time.Now())
	require.NoError(t, err)
	client, err := ldp.NewClient(*current.Document.LDP)
	require.NoError(t, err)
	defer client.Close()
	_, err = client.FetchV3(ctx, base, ldp.RequestV3{Subtree: merkle.Interval{Start: 0, End: 1}})
	require.ErrorIs(t, err, ldp.ErrRetrieval)
	for _, r := range readers[1:] {
		r.advance(t, sourceLDP, 5, 9)
	}
	require.Equal(t, before, unavailable.capture(t))
	unavailable.checkHead(t, 5)
}

func isolatedReader(t *testing.T, origin *crossReader) *crossReader {
	t.Helper()
	// Same pinned CA, but separately provisioned local trust and stores.
	r := &crossReader{driver: origin.driver, f: origin.f, doc: cloneGenerationDocument(t, origin.doc), crl: origin.crl, entries: origin.entries, directory: t.TempDir()}
	t.Cleanup(func() { r.shutdown(t) })
	r.reopen(t, true)
	r.install(t)
	return r
}

func TestContinuityDomainsAliasesAndReplacement(t *testing.T) {
	ctx := t.Context()
	a := newCrossReader(t, 12)
	b := isolatedReader(t, a)
	a.advance(t, sourceLDP, 0, 4)
	b.advance(t, sourcePrivate, 0, 3)
	av, bv := a.verifier(t), b.verifier(t)
	pin, head := av.CapturedHead()
	second, otherHead := bv.CapturedHead()
	require.Equal(t, pin, second)
	require.NotEqual(t, head, otherHead)
	// Equal pin and policy digest do not let an application reuse cached
	// snapshot data from another store without that store's own prefix proof.
	cached := a.packet(t, av, sourceLDP, 4, 7, 0)
	before := b.capture(t)
	_, err := bv.AcquireSubtreeAtHead(ctx, crossBytes(t, cached), head, time.Hour, 0, time.Now())
	require.ErrorIs(t, err, ErrHeadConflict)
	require.ErrorIs(t, b.submit(t, bv, cached), ErrContinuityProof)
	require.Equal(t, before, b.capture(t))
	b.advance(t, sourcePublic, 3, 6)
	a.checkHead(t, 4)
	a.doc.PolicyVersion++
	a.doc.LDP.AllowedBaseURIs = []string{"https://another.example.test/1/ldp", "https://alt-mirror.example.test/1/ldp"}
	a.doc.Public.MirrorPrefixURL = "https://alt-mirror.example.test/mtc"
	a.install(t)
	a.reopen(t, false)
	a.checkHead(t, 4)
	av = a.verifier(t)
	same, latest := av.CapturedHead()
	require.Equal(t, pin, same)
	require.Equal(t, head, latest)
	require.ErrorIs(t, a.submit(t, av, cached), ErrState)
	missing := a.packet(t, av, sourceLDP, 0, 7, 0)
	require.ErrorIs(t, a.submit(t, av, missing), ErrContinuityProof)
	a.advance(t, sourceLDP, 4, 7)
	b.checkHead(t, 6)
	// A new key is a new instance even under the same authority and CA ID.
	replacement := newCrossReader(t, 12)
	require.Equal(t, a.doc.Instance.CAID, replacement.doc.Instance.CAID)
	require.Equal(t, a.doc.Instance.AuthorityID, replacement.doc.Instance.AuthorityID)
	require.NotEqual(t, a.doc.Instance.CAPublic, replacement.doc.Instance.CAPublic)
	prior := a.capture(t)
	for _, open := range []func() (*GenerationStore, error){
		func() (*GenerationStore, error) {
			return OpenGenerationForUse(ctx, a.config, a.anchor, replacement.doc.Instance, 1<<20)
		},
		func() (*GenerationStore, error) {
			return OpenGenerationForUpdate(ctx, a.config, a.anchor, replacement.doc.Instance, 1<<20)
		},
	} {
		st, err := open()
		require.ErrorIs(t, err, ErrState)
		require.Nil(t, st)
	}
	require.Equal(t, prior, a.capture(t))
	newID, empty := replacement.verifier(t).CapturedHead()
	require.NotEqual(t, pin, newID)
	require.Zero(t, empty.Size)
	replacement.advance(t, sourceLDP, 0, 7)
	a.checkHead(t, 7)
	b.checkHead(t, 6)
}

// Embed an expired certificate next to the current certificate. Its new
// subtree proof is valid, so a refusal cannot be blamed on a missing branch.
func oldDomainLeaf(t *testing.T, r *crossReader, old time.Time) []byte {
	t.Helper()
	raw, err := x509.ParseCertificate(r.f.relative)
	require.NoError(t, err)
	entry, err := certificate.EntryFromTBS(raw.RawTBSCertificate, nil)
	require.NoError(t, err)
	past, tbs, err := certificate.BuildEntry(&x509.Certificate{
		NotBefore: old.Add(-time.Hour), NotAfter: old.Add(time.Hour),
		DNSNames: []string{"example.test"}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, raw.RawSubjectPublicKeyInfo, r.doc.Instance.CAID, 1, 1, r.doc.Limits)
	require.NoError(t, err)
	leaf, err := certificate.Assemble(tbs, merkle.Proof{Subtree: merkle.Interval{Start: 1, End: 2}}, r.doc.Limits)
	require.NoError(t, err)
	r.entries, err = merkle.NewTree([][]byte{entry, past, {2}, {3}, {4}, {5}, {6}, {7}, {8}}, 9)
	require.NoError(t, err)
	return leaf
}

// The durable head carries no acceptance date. Exercise both historical
// and new attestations on the same pinned prefix without changing clocks.
// Older signatures must fail at today's boundary, not reset that prefix.
func TestContinuityDomainsLongAbsence(t *testing.T) {
	for _, days := range []int{1, 7, 30, 90, 180, 365, 730} {
		t.Run(fmt.Sprintf("%d-days", days), func(t *testing.T) {
			ctx := t.Context()
			r := newCrossReader(t, 9)
			gap := time.Duration(days) * 24 * time.Hour
			past := r.f.now.Add(-gap)
			expired := oldDomainLeaf(t, r, past)
			r.advance(t, sourceFiles, 0, 3)
			r.reopen(t, false)
			v := r.verifier(t)
			_, h := v.CapturedHead()
			before := r.capture(t)
			stale := r.packet(t, v, sourceLDP, 0, 3, gap)
			require.Equal(t, h.Root, stale.Log.Root)
			policy, err := v.policyAt(r.f.now)
			require.NoError(t, err)
			// Establish that the older votes really were valid for this exact H.
			times, err := ldp.VerifiedVotes(*stale.Log.LDP, policy, past, ldp.Freshness{MaxAge: 120 * time.Second})
			require.NoError(t, err)
			require.Equal(t, []uint64{uint64(past.Unix()), uint64(past.Unix())}, times)
			require.ErrorIs(t, r.submit(t, v, stale), ldp.ErrEncoding)
			require.Equal(t, before, r.capture(t))
			// A fresh re-attestation of the unchanged root is sufficient for inactivity.
			require.NoError(t, r.submit(t, v, r.packet(t, v, sourceLDP, 0, 3, 0)))
			require.Equal(t, before, r.capture(t))
			noLongerActive := r.packet(t, v, sourceLDP, 3, 9, 0)
			noLongerActive.Landmark.ExpiresAt = past.Add(time.Hour).Unix()
			require.ErrorIs(t, r.submit(t, v, noLongerActive), ErrState)
			require.Equal(t, before, r.capture(t))
			// Retention immediately before, at and after H=3. With floor=4
			// the first perfect prefix is indivisible and no longer covers 3.
			complete := r.packet(t, v, sourceLDP, 3, 9, 0)
			for _, floor := range []uint64{2, 3, 4} {
				cuts, err := merkle.ArchiveCuts(0, 9, floor, [64]byte{}, false)
				require.NoError(t, err)
				partition, err := merkle.BuildPartition(cuts, r.entries.SubtreeHash)
				require.NoError(t, err)
				err = partition.VerifyArchive(3, h.Root, 9, complete.Log.Root, floor, [64]byte{}, false)
				if floor > 3 {
					require.ErrorIs(t, err, merkle.ErrRange)
					partial := complete
					partial.Log.Partition = &partition
					require.ErrorIs(t, r.submit(t, v, partial), ErrContinuityProof)
					require.Equal(t, before, r.capture(t))
				} else {
					require.NoError(t, err)
					independent := isolatedReader(t, r)
					independent.advance(t, sourceFiles, 0, 3)
					retained := complete
					retained.Log.Partition = &partition
					require.NoError(t, independent.submit(t, independent.verifier(t), retained))
					independent.checkHead(t, 9)
					independent.shutdown(t)
				}
			}
			// Separately supplied complete evidence can still bridge the old prefix.
			require.NoError(t, r.submit(t, v, complete))
			r.reopen(t, false)
			r.checkHead(t, 9)
			v = r.verifier(t)
			before = r.capture(t)
			old := r.packet(t, v, sourceLDP, 0, 9, 0)
			root, err := r.entries.SubtreeHash(1, 2)
			require.NoError(t, err)
			path, err := r.entries.ConsistencyProof(1, 2, 9)
			require.NoError(t, err)
			old.Landmark = certificate.GenericLandmark{Number: 2, PreviousSize: 1, Size: 2, ExpiresAt: r.f.now.Add(time.Minute).Unix(),
				Subtrees: []certificate.GenericTrustedSubtree{{Start: 1, End: 2, Hash: root[:]}}}
			old.Log.Subtrees = []GenerationSubtreeEvidence{{Landmark: 2, Start: 1, End: 2, Consistency: path}}
			live, err := v.AcquireSubtree(ctx, crossBytes(t, old), time.Hour, 0, time.Now())
			require.NoError(t, err)
			_, err = live.VerifyRelative(ctx, expired, time.Now())
			require.Error(t, err)
			// The lifecycle verifier defers only expiration. It proves that the
			// certificate otherwise passes with the same chain, CRL, leaf and path.
			leaf, err := live.VerifyRelativeForLifecycle(ctx, expired, time.Now())
			require.NoError(t, err)
			require.True(t, leaf.NotAfter.Before(r.f.now))
			require.Equal(t, before, r.capture(t))
			// A fresh log cannot inherit either a head or a signature of its predecessor.
			next, err := r.store.OpenVerifier(ctx, 2, r.crl, time.Now())
			require.NoError(t, err)
			_, blank := next.CapturedHead()
			require.Zero(t, blank.Size)
			wrong := r.f.signedSize(t, 1, 3, h.Root)
			wrong.Number = 2
			require.ErrorIs(t, next.SubmitCheckpoint(ctx, checkpointPacket(t, next, wrong)), ErrState)
			require.Equal(t, before, r.capture(t))
			require.NoError(t, next.SubmitCheckpoint(ctx, checkpointPacket(t, next, r.f.signedSize(t, 2, 3, h.Root))))
			r.reopen(t, false)
			heads, err := r.store.ExportGenerationHeads(ctx)
			require.NoError(t, err)
			require.Equal(t, []GenerationHead{{Log: 1, Size: 9, Root: r.entries.Root()}, {Log: 2, Size: 3, Root: h.Root}}, heads.Heads)
		})
	}
}

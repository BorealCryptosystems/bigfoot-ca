// Copyright 2027 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"crypto/sha256"
	"crypto/x509"
	"math/bits"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ldp"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/stretchr/testify/require"
)

// A uniform tree permits an independent prefix calculation without storing
// a million entries. A single public object set is shared by both cohorts.
func TestLongRangeCheckpointComparison(t *testing.T) {
	const target = 1_000_000
	const h = 900_000
	const block = h / 512
	var levels [21]merkle.Hash
	levels[0] = merkle.LeafHash([]byte("repeated"))
	for i := 1; i < len(levels); i++ {
		levels[i] = merkle.NodeHash(levels[i-1], levels[i-1])
	}
	root := func(n uint64) merkle.Hash {
		r := levels[bits.TrailingZeros64(n)]
		for n &= n - 1; n != 0; n &= n - 1 {
			r = merkle.NodeHash(levels[bits.TrailingZeros64(n)], r)
		}
		return r
	}
	build := func(cuts []uint64) merkle.Partition {
		p, err := merkle.BuildPartition(cuts, func(start, end uint64) (merkle.Hash, error) {
			require.Equal(t, 1, bits.OnesCount64(end-start))
			return root(end - start), nil
		})
		require.NoError(t, err)
		return p
	}
	snapshot := sha256.Sum256([]byte("historical objects"))
	objects := map[string][]byte{}
	add := func(kind string, number uint64, mask [64]byte, status uint8, p merkle.Partition) {
		wire, e := ldp.MarshalObjectV3(ldp.ObjectRequest{Snapshot: snapshot, Kind: kind, Block: number}, mask, status, p)
		require.NoError(t, e)
		require.LessOrEqual(t, len(wire), ldp.MaxObjectBytesV3)
		objects[kind] = wire
	}
	var mask [64]byte
	for _, i := range []uint64{h % 512, (h + 1) % 512} {
		mask[i/8] |= 1 << (i % 8)
	}
	add("descriptor", block, mask, 1, merkle.Partition{})
	add("window", 0, [64]byte{}, 0, build([]uint64{0, 950_000, 960_000, 970_000, 980_000, 990_000, target}))
	for _, kind := range []string{"compact", "universal"} {
		cuts, e := merkle.ArchiveCuts(block, target, 0, mask, kind == "compact")
		require.NoError(t, e)
		add(kind, block, mask, 1, build(cuts))
	}
	var mu sync.Mutex
	var requests []string
	// Serve fixed public objects only. The reader never sends a position,
	// root, leaf index, byte range or certificate to this archive.
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		req, err := ldp.ParseObjectPath(strings.TrimPrefix(r.URL.Path, "/1/"))
		if err != nil || req.Snapshot != snapshot || r.Method != "GET" || r.URL.RawQuery != "" || r.ContentLength != 0 || r.Header.Get("Range") != "" ||
			req.Kind != "window" && req.Block != block || objects[req.Kind] == nil {
			t.Error("unexpected archive request")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		requests = append(requests, req.Kind)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(objects[req.Kind])
	}))
	defer srv.Close()
	base := srv.URL + "/1/ldp"
	policy := ldp.RetrievalPolicy{ExperimentalOID: "1.3.6.1.4.1.64829.9.1", AllowedBaseURIs: []string{base}, AllowedCIDRs: []string{"127.0.0.0/8"}, TLSRootsDER: [][]byte{srv.Certificate().Raw},
		MaxURIBytes: 4096, MaxResponseBytes: 1 << 20, MaxLandmarkBytes: 64 << 10, MaxActiveLandmarks: 16, MaxProofs: 3, MaxHashesPerProof: 96, MaxSignatures: 2, TimeoutSeconds: 300, MaxCheckpointAgeSeconds: 3600}
	rpc, e := ldp.NewClient(policy)
	require.NoError(t, e)
	defer rpc.Close()
	for _, tc := range []struct {
		name string
		size uint64
		want []string
	}{
		{"window", 950_000, []string{"window"}},
		{"compact", h, []string{"window", "descriptor", "compact"}},
		{"universal", h + 2, []string{"window", "descriptor", "universal"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mu.Lock()
			requests = nil
			mu.Unlock()
			store, view, sign := archiveReader(t, &policy)
			previous := root(tc.size)
			previous[0] ^= 1
			local := truststate.GenerationHead{Log: 1, Size: tc.size, Root: previous}
			seen := view.DistributionObservation()
			r := ldp.ResponseV3{Snapshot: snapshot, Checkpoint: sign(target, root(target)), Window: build([]uint64{0, 960_000, 970_000, 980_000, 990_000, target})}
			first := ldp.ResponseV3{Checkpoint: sign(tc.size, previous)}
			ctx := t.Context()
			require.NoError(t, seen.Compare(ctx, "ldp-amendment-v3", checkpointObservation(1, first, nil), time.Hour, 0))
			compare := func(p *merkle.Partition) error {
				return seen.Compare(ctx, "ldp-amendment-v3", checkpointObservation(1, r, p), time.Hour, 0)
			}
			require.NoError(t, compare(&r.Window))
			p, err := continuityPartition(ctx, rpc, base, r, local, new(archiveSelection), compare)
			require.ErrorIs(t, err, truststate.ErrDivergence)
			require.Nil(t, p)
			mu.Lock()
			got := requests
			mu.Unlock()
			require.Equal(t, tc.want, got)
			incident, e := store.PendingConflict(ctx, 1)
			require.NoError(t, e)
			require.Zero(t, incident.Resume.Size)
			c := incident.Conflict
			require.Equal(t, local.Size, c.Size)
			require.Equal(t, previous, c.First)
			require.Equal(t, root(tc.size), c.Derived)
			require.Equal(t, uint64(target), c.SecondSize)
			require.Equal(t, root(target), c.Second)
			path, e := c.PrefixPath()
			require.NoError(t, e)
			require.True(t, merkle.VerifyConsistency(target, 0, c.Size, path, c.Derived, c.Second))
		})
	}
}

func archiveReader(t *testing.T, retrieval *ldp.RetrievalPolicy) (*truststate.GenerationStore, *truststate.GenerationVerifier, func(uint64, merkle.Hash) ldp.Checkpoint) {
	t.Helper()
	key, e := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, e)
	id := []byte{1}
	name, e := certificate.Name(id)
	require.NoError(t, e)
	signer, e := cosign.NewSigner(name, key)
	require.NoError(t, e)
	origin, e := certificate.LogOrigin(id, 1)
	require.NoError(t, e)
	pub := signer.Public().Bytes()
	now := time.Now().UTC()
	d := truststate.TrustGenerationV1{
		FormatVersion: 1,
		Instance:      truststate.TrustInstancePin{FormatVersion: 1, AuthorityID: "archive", CAID: id, CAAlgorithm: "ML-DSA-44", CAPublic: pub, MerkleAlgorithm: "RFC9162-SHA256"},
		PolicyVersion: 1, ExpiresAt: now.Add(time.Hour).Unix(), Distribution: "ldp-amendment-v3", LDP: retrieval,
		Continuity:   &truststate.ContinuityPolicy{Sources: []string{"ldp-amendment-v3"}, AllowBootstrap: true, MaxAgeSeconds: 3600},
		Validation:   truststate.GenerationValidation{Mode: "local"},
		LogRange:     truststate.GenerationLogRange{First: 1, Last: 1},
		Cosigners:    []truststate.GenerationCosigner{{ID: id, Role: "issuer", Algorithm: "ML-DSA-44", Public: pub, Required: true}},
		MinimumValid: 1, Revocation: "not-required", MaxRevokedRanges: 4,
		Mode: certificate.TrustDirectKey, Purpose: x509.ExtKeyUsageServerAuth, Limits: certificate.DefaultLimits(),
	}
	store := generationTransportStore(t, d.Instance)
	wire, e := truststate.EncodeTrustGenerationV1(d, now, 1<<20)
	require.NoError(t, e)
	approved := truststate.TrustTransitionApproval{PolicyVersion: 1, Digest: sha256.Sum256(wire), Validation: d.Validation}
	prepared, e := store.PrepareLocalGeneration(t.Context(), wire, approved, nil, now)
	require.NoError(t, e)
	_, e = store.ApplyGeneration(t.Context(), prepared, now)
	require.NoError(t, e)
	view, e := store.OpenVerifier(t.Context(), 1, nil, now)
	require.NoError(t, e)
	return store, view, func(size uint64, root merkle.Hash) ldp.Checkpoint {
		sig, e := signer.Sign(origin, uint64(now.Unix()), 0, size, root)
		require.NoError(t, e)
		return ldp.Checkpoint{Size: size, Root: root, Signatures: []ldp.TimedCosignature{{ID: id, Timestamp: sig.Timestamp, Signature: sig.Bytes}}}
	}
}

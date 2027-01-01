// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ldp"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/stretchr/testify/require"
)

// Serve canonical, precomputed public objects over real HTTPS. This test
// isolates request selection. Worker tests cover signing and publication.
func TestContinuityObjectRetrieval(t *testing.T) {
	const n = 1100
	entries := make([][]byte, n)
	for i := range entries {
		entries[i] = []byte{byte(i), byte(i >> 8)}
	}
	tree, err := merkle.NewTree(entries, n)
	require.NoError(t, err)
	root := tree.Root()
	build := func(cuts []uint64) merkle.Partition {
		p, err := merkle.BuildPartition(cuts, tree.SubtreeHash)
		require.NoError(t, err)
		return p
	}
	r := ldp.ResponseV3{Snapshot: sha256.Sum256([]byte("common envelope")), Checkpoint: ldp.Checkpoint{Size: n, Root: root}, Window: build([]uint64{0, 1060, 1070, 1080, 1090, n})}
	var mask [64]byte
	for _, i := range []int{7, 8, 255} {
		mask[i/8] |= 1 << (i % 8)
	}
	objects := map[string][]byte{}
	add := func(kind string, j uint64, status byte, bits [64]byte, p merkle.Partition) {
		b, err := ldp.MarshalObjectV3(ldp.ObjectRequest{Snapshot: r.Snapshot, Kind: kind, Block: j}, bits, status, p)
		require.NoError(t, err)
		objects[kind] = b
	}
	add("window", 0, 0, [64]byte{}, build([]uint64{0, 980, 990, 1000, 1010, 1020, 1030, 1040, 1050, 1060, 1070, 1080, 1090, n}))
	add("descriptor", 1, 1, mask, merkle.Partition{})
	for _, kind := range []string{"compact", "universal"} {
		cuts, err := merkle.ArchiveCuts(1, n, 0, mask, kind == "compact")
		require.NoError(t, err)
		add(kind, 1, 1, mask, build(cuts))
	}
	var mu sync.Mutex
	var paths []string
	corrupt := ""
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		req, err := ldp.ParseObjectPath(strings.TrimPrefix(q.URL.Path, "/1/"))
		if err != nil || req.Snapshot != r.Snapshot || q.Method != "GET" || q.URL.RawQuery != "" || q.ContentLength != 0 || q.Header.Get("Cookie") != "" || q.Header.Get("Range") != "" || q.Header.Get("If-None-Match") != "" || req.Kind != "window" && req.Block != 1 {
			t.Error("unexpected reader disclosure or object")
			http.Error(w, "invalid", 400)
			return
		}
		paths = append(paths, req.Kind)
		w.Header().Set("Content-Type", "application/octet-stream")
		body := append([]byte(nil), objects[req.Kind]...)
		if corrupt == req.Kind {
			body[len(body)-1] ^= 1
		}
		_, _ = w.Write(body)
	}))
	defer srv.Close()
	base := srv.URL + "/1/ldp"
	rpc, err := ldp.NewClient(ldp.RetrievalPolicy{ExperimentalOID: "1.3.6.1.4.1.64829.9.1", AllowedBaseURIs: []string{base}, AllowedCIDRs: []string{"127.0.0.0/8"}, TLSRootsDER: [][]byte{srv.Certificate().Raw}, MaxURIBytes: 4096, MaxResponseBytes: 1 << 20, MaxLandmarkBytes: 64 << 10, MaxActiveLandmarks: 16, MaxProofs: 3, MaxHashesPerProof: 96, MaxSignatures: 2, TimeoutSeconds: 60, MaxCheckpointAgeSeconds: 3600})
	require.NoError(t, err)
	defer rpc.Close()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	fetch := func(h uint64, bad string, archive *archiveSelection, want []string) error {
		mu.Lock()
		paths = nil
		corrupt = bad
		mu.Unlock()
		previous, err := tree.SubtreeHash(0, h)
		require.NoError(t, err)
		p, err := continuityPartition(ctx, rpc, base, r, truststate.GenerationHead{Log: 1, Size: h, Root: previous}, archive, func(*merkle.Partition) error { return nil })
		mu.Lock()
		actual := paths
		mu.Unlock()
		require.Equal(t, want, actual)
		if err == nil {
			require.NotNil(t, p)
			require.NoError(t, p.Verify(h, previous, n, root))
		}
		return err
	}
	compact := []string{"window", "descriptor", "compact"}
	universal := []string{"window", "descriptor", "universal"}
	for _, h := range []uint64{1090, 1070, 1060} {
		require.NoError(t, fetch(h, "", new(archiveSelection), nil))
	}
	for _, h := range []uint64{512, 980, 990, 1030} {
		require.NoError(t, fetch(h, "", new(archiveSelection), []string{"window"}))
	}
	for _, h := range []uint64{519, 520, 767} {
		require.NoError(t, fetch(h, "", new(archiveSelection), compact))
	}
	for _, h := range []uint64{513, 518, 800} {
		require.NoError(t, fetch(h, "", new(archiveSelection), universal))
	}
	require.Error(t, fetch(519, "compact", new(archiveSelection), compact))
	require.Error(t, fetch(518, "universal", new(archiveSelection), universal))
	require.Error(t, fetch(519, "window", new(archiveSelection), []string{"window"}))
	// A forged first descriptor can force an incompatible cohort. Never
	// refine the disclosed position on a later endpoint in the same attempt.
	poisoned := new(archiveSelection)
	require.ErrorIs(t, fetch(519, "descriptor", poisoned, compact), ldp.ErrContinuityInvalid)
	require.ErrorIs(t, fetch(519, "", poisoned, []string{"window", "descriptor"}), ldp.ErrContinuityInvalid)
	pinned := new(archiveSelection)
	require.NoError(t, fetch(519, "", pinned, compact))
	require.Error(t, fetch(519, "descriptor", pinned, []string{"window", "descriptor"}))
}

func TestAcquisitionTime(t *testing.T) {
	now := time.Now()
	leaf := &x509.Certificate{NotBefore: now, NotAfter: now.Add(time.Hour)}
	early := checkAcquisitionTime(leaf, now.Add(-time.Nanosecond))
	require.ErrorIs(t, early, truststate.ErrValidationExpired)
	require.ErrorContains(t, early, "certificate not yet valid")
	require.NoError(t, checkAcquisitionTime(leaf, now))
	require.ErrorIs(t, checkAcquisitionTime(leaf, leaf.NotAfter), truststate.ErrValidationExpired)
}

func TestRetryEndpoint(t *testing.T) {
	for _, e := range []error{truststate.ErrContinuityProof, truststate.ErrOlderCheckpoint, ldp.ErrEncoding, truststate.ErrRetention} {
		require.True(t, retryEndpoint(e))
		for _, stop := range []error{truststate.ErrDivergence, truststate.ErrGenerationIncomplete, truststate.ErrGenerationObservationFailed, truststate.ErrHeadAdvanced} {
			require.False(t, retryEndpoint(errors.Join(stop, e)))
		}
	}
	for _, stop := range []error{context.Canceled, context.DeadlineExceeded, truststate.ErrState, truststate.ErrGenerationChanged, truststate.ErrGenerationCRLChanged, truststate.ErrHeadConflict, nil} {
		require.False(t, retryEndpoint(stop))
	}
}

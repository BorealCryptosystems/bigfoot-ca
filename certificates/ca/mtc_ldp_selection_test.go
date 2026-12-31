// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/landmark"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ldp"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/stretchr/testify/require"
)

func TestMTCIndependentLDPSelection(t *testing.T) {
	ctx := t.Context()
	x := newMTCFamilyRuntimeFixtureCapacity(t, "bbolt", 6)
	cfg := mtcCATestConfig(t, t.TempDir())
	cfg.MTC, cfg.DB, cfg.AuthorityConfig = x.cfg.MTC, x.cfg.DB, x.cfg.AuthorityConfig
	cfg.MTC.Public, cfg.MTC.LDP, cfg.CRL = nil, nil, nil
	auth, err := authority.New(cfg, authority.WithDatabase(x.owner), authority.WithMTCRole())
	require.NoError(t, err)
	t.Cleanup(auth.CloseForReload)
	opened, selected, err := x.selector.current(ctx)
	require.NoError(t, err)
	defer func() { require.NoError(t, opened.Close()) }()
	manager, err := landmark.NewFamily(x.selector.family, ledger.FamilyLandmarkOptions{
		Cadence: time.Second, MaxLifetime: time.Hour, MaxScanEntries: 6, MaxActive: 8,
	})
	require.NoError(t, err)
	options, client := mtcFamilyPublicOptions(t)
	options.ldpCheckpointInterval = time.Hour
	peer, public := startMTCFamilyPublic(t, x, auth, options)
	prefix := peer.URL + "/proofs/1/"
	now := time.Now().UTC().Truncate(time.Second)
	submit := func(i byte) {
		t.Helper()
		key, _, err := ed25519.GenerateKey(rand.Reader)
		require.NoError(t, err)
		spki, err := x509.MarshalPKIXPublicKey(key)
		require.NoError(t, err)
		_, err = opened.Issuer.SubmitContext(ctx, [32]byte{i}, &x509.Certificate{
			NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
			DNSNames: []string{"example.test"}, KeyUsage: x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}, spki)
		require.NoError(t, err)
		ok, err := opened.Worker.Step(ctx)
		require.NoError(t, err)
		require.True(t, ok)
	}
	allocate := func(i int) {
		t.Helper()
		changed, err := manager.Step(now.Add(time.Duration(i) * time.Second))
		require.NoError(t, err)
		require.True(t, changed)
	}
	get := func(path string, status int) []byte {
		t.Helper()
		got, data, err := mtcFamilyHTTPRead(client, http.MethodGet, prefix+path)
		require.NoError(t, err)
		require.Equal(t, status, got, path)
		return data
	}
	reply := func(n uint64) ldp.ResponseV3 {
		t.Helper()
		data := get("ldp?v=3&st=0&ed=1", 200)
		r, err := ldp.ParseResponseV3(data, ldp.Limits{MaxResponseBytes: 64 << 10, MaxLandmarkBytes: 64 << 10, MaxCheckpointBytes: 64 << 10, MaxProofs: 3, MaxHashesPerProof: 96, MaxSignatures: 2})
		require.NoError(t, err)
		require.Equal(t, n, r.Checkpoint.Size)
		require.NoError(t, r.Window.VerifyTarget(n, r.Checkpoint.Root))
		return r
	}
	submit(1)
	allocate(1)
	require.NoError(t, public.Promote(ctx))
	first := reply(1)
	submit(2)
	require.NoError(t, public.Promote(ctx))
	_, note, ok, err := opened.Journal.PublishedCheckpoint()
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, note, get("checkpoint", 200))
	require.Equal(t, first, reply(1), "C2SP growth alone cannot advance a fresh v3 snapshot")
	get("ldp?v=3&st=1&ed=2", 503)
	submit(3)
	allocate(3)
	require.Equal(t, first, reply(1), "GET must not mix later landmarks into the captured list")
	// The live landmark list exceeds this producer's budget. C2SP
	// must still advance and leave the prior v3 envelope intact.
	limited := options
	limited.limits.MaxActiveLandmarks = 1
	_, refused := startMTCFamilyPublic(t, x, auth, limited)
	require.NoError(t, refused.Promote(ctx))
	_, promoted, ok, err := opened.Journal.PublishedCheckpoint()
	require.NoError(t, err)
	require.True(t, ok)
	require.NotEqual(t, note, promoted)
	require.Equal(t, promoted, get("checkpoint", 200))
	require.Equal(t, first, reply(1))
	require.NoError(t, public.Promote(ctx))
	third := reply(3)
	get(fmt.Sprintf("continuity/v3/%x/window", first.Snapshot), 503)
	for i := byte(4); i <= 6; i++ {
		submit(i)
		require.NoError(t, public.Promote(ctx))
	}
	require.Equal(t, third, reply(3))
	// This owner has an unchanged 24-hour cadence, but the previous
	// selection reaches its early deadline after two seconds. The old
	// selection must still be fresh when the larger tree is promoted.
	options.ldpCheckpointInterval = 24 * time.Hour
	options.checkpointAge = 4 * time.Second
	oldest := min(third.Checkpoint.Signatures[0].Timestamp, third.Checkpoint.Signatures[1].Timestamp)
	stamp := time.Unix(int64(oldest), 0)
	time.Sleep(time.Until(stamp.Add(2 * time.Second)))
	require.True(t, time.Now().Before(stamp.Add(options.checkpointAge)))
	_, due := startMTCFamilyPublic(t, x, auth, options)
	require.NoError(t, due.Promote(ctx))
	require.True(t, time.Now().Before(stamp.Add(options.checkpointAge)))
	require.Equal(t, uint64(6), reply(6).Checkpoint.Size)
	trust := selected.Runtime.Trust
	_, err = x.selector.family.Rotate(ctx, 1, x.selector.views, trust.CAPublic, trust.MirrorID, trust.MirrorPublic)
	require.NoError(t, err)
	require.NoError(t, public.Promote(ctx))
	closed := reply(6)
	allocate(6)
	require.NoError(t, public.Promote(ctx))
	final := reply(6)
	get(fmt.Sprintf("continuity/v3/%x/window", closed.Snapshot), 200)
	require.NotEqual(t, closed.Snapshot, final.Snapshot, "the last landmark can follow closed-log promotion")
	require.Equal(t, closed.Window, final.Window, "no duplicate size")
	marker := x.mirrorCalls.Load()
	for _, kind := range []string{"descriptor", "compact", "universal"} {
		path := fmt.Sprintf("continuity/v3/%x/0/%s", final.Snapshot, kind)
		wire := get(path, 200)
		obj, err := ldp.ParseObjectV3(ldp.ObjectRequest{Snapshot: final.Snapshot, Kind: kind}, wire)
		require.NoError(t, err)
		require.Equal(t, ledger.LDPIndexComplete, obj.Status)
		require.Equal(t, [64]byte{0x0a}, obj.Mask)
		if kind != "descriptor" {
			require.NoError(t, obj.Partition.Verify(3, third.Checkpoint.Root, 6, final.Checkpoint.Root))
			if kind == "universal" {
				root, err := opened.Journal.RootAt(2)
				require.NoError(t, err)
				require.NoError(t, obj.Partition.Verify(2, root, 6, final.Checkpoint.Root))
			}
		}
	}
	require.Equal(t, marker, x.mirrorCalls.Load())
}

func TestMTCClosedLDPPriority(t *testing.T) {
	ctx := t.Context()
	x := newMTCFamilyRuntimeFixture(t, "bbolt")
	cfg := mtcCATestConfig(t, t.TempDir())
	cfg.MTC, cfg.DB, cfg.AuthorityConfig = x.cfg.MTC, x.cfg.DB, x.cfg.AuthorityConfig
	cfg.MTC.Public, cfg.MTC.LDP, cfg.CRL = nil, nil, nil
	auth, err := authority.New(cfg, authority.WithDatabase(x.owner), authority.WithMTCRole())
	require.NoError(t, err)
	t.Cleanup(auth.CloseForReload)
	manager, err := landmark.NewFamily(x.selector.family, ledger.FamilyLandmarkOptions{
		Cadence: time.Second, MaxLifetime: time.Hour, MaxScanEntries: 1, MaxActive: 8,
	})
	require.NoError(t, err)
	options, client := mtcFamilyPublicOptions(t)
	options.ldpCheckpointInterval = time.Hour
	peer, public := startMTCFamilyPublic(t, x, auth, options)
	now := time.Now().UTC().Truncate(time.Second)
	read := func(number byte, path string, want int) {
		t.Helper()
		got, _, err := mtcFamilyHTTPRead(client, http.MethodGet, fmt.Sprintf("%s/proofs/%d/%s", peer.URL, number, path))
		require.NoError(t, err)
		require.Equal(t, want, got, path)
	}
	const route = "ldp?v=3&st=0&ed=1"
	for i := byte(1); i <= 2; i++ {
		opened, selected, err := x.selector.current(ctx)
		require.NoError(t, err)
		key, _, err := ed25519.GenerateKey(rand.Reader)
		require.NoError(t, err)
		spki, err := x509.MarshalPKIXPublicKey(key)
		require.NoError(t, err)
		_, err = opened.Issuer.SubmitContext(ctx, [32]byte{i}, &x509.Certificate{
			NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
			DNSNames: []string{"example.test"}, KeyUsage: x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}, spki)
		require.NoError(t, err)
		ok, err := opened.Worker.Step(ctx)
		require.NoError(t, err)
		require.True(t, ok)
		trust := selected.Runtime.Trust
		_, err = x.selector.family.Rotate(ctx, uint16(i), x.selector.views, trust.CAPublic, trust.MirrorID, trust.MirrorPublic)
		require.NoError(t, err)
		require.NoError(t, public.Promote(ctx))
		through, err := x.selector.family.PublicPromotionThrough(ctx)
		require.NoError(t, err)
		require.Equal(t, uint16(i), through)
		allocated, err := manager.Step(now.Add(time.Duration(i) * time.Second))
		require.NoError(t, err)
		require.True(t, allocated)
		if i == 2 {
			// Interrupt the first priority tick. An unrelated closed C2SP
			// checkpoint remains public. Restore the original signed bytes.
			j := opened.Journal.(*ledger.NoSQLJournal)
			record, token, err := j.LocalPublicRecord(ctx)
			require.NoError(t, err)
			bad := record
			bad.Note = append([]byte(nil), record.Note...)
			bad.Note[len(bad.Note)-3] ^= 1
			require.NoError(t, j.StoreLocalPublicRecord(ctx, token, bad))
			require.NoError(t, public.Promote(ctx))
			read(1, "checkpoint", 200)
			read(2, route, 503)
			_, token, err = j.LocalPublicRecord(ctx)
			require.NoError(t, err)
			require.NoError(t, j.StoreLocalPublicRecord(ctx, token, record))
			// Break only index block zero of family member 2. The log
			// key has the NoSQL family prefix (version, uint16 log).
			table := ledger.NoSQLJournalTable()
			key := append([]byte{1, 0, 2, 'I'}, make([]byte, 8)...)
			require.NoError(t, x.owner.Set(table, key, []byte{1}))
			require.NoError(t, public.Promote(ctx))
			read(2, "checkpoint", 200)
			read(2, route, 503)
			require.NoError(t, x.owner.Del(table, key))
		}
		require.NoError(t, public.Promote(ctx))
		read(i, route, 200)
		require.NoError(t, opened.Close())
	}
	// Revisit 1 and 2 on subsequent ticks without further attestations.
	calls := x.mirrorCalls.Load()
	for i := byte(1); i <= 2; i++ {
		table := ledger.NoSQLJournalTable()
		key := append([]byte{1, 0, i}, "LDP-v3"...)
		require.NoError(t, x.owner.Del(table, key))
		read(i, route, 503)
		require.NoError(t, public.Promote(ctx))
		read(i, route, 200)
	}
	require.Equal(t, calls, x.mirrorCalls.Load())
}

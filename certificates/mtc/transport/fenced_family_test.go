// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/guard"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/mirror"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/stretchr/testify/require"
)

func serveFencedFamily(t *testing.T, handler http.Handler, roots *x509.CertPool, serverIdentity tls.Certificate) func(tls.Certificate) *Client {
	t.Helper()
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{serverIdentity},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots,
	}
	server.StartTLS()
	t.Cleanup(server.Close)
	return func(identity tls.Certificate) *Client {
		client, err := NewClient(server.URL, &tls.Config{RootCAs: roots, Certificates: []tls.Certificate{identity}},
			ClientOptions{Timeout: 300 * time.Second, MaxRequestBytes: 32768, MaxResponseBytes: 32768})
		require.NoError(t, err)
		t.Cleanup(client.http.CloseIdleConnections)
		return client
	}
}

func TestFencedGuardFamilyRPC(t *testing.T) {
	pool, server, authorized, foreign := testTLS(t)
	family, err := guard.OpenFencedFamily(filepath.Join(t.TempDir(), "guard.db"), "oid/1.3.6.1.4.1.32473.1.0.1", 2, 1, 1)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, family.Close()) })
	roles := RoleFingerprints{Guard: sha256.Sum256(authorized.Certificate[0]), Mirror: sha256.Sum256(foreign.Certificate[0])}
	limits := Limits{MaxBodyBytes: 32768, MaxConcurrent: 2}
	_, err = NewGuardFamilyHandler(family, roles, limits)
	require.Error(t, err, "local handler must not expose the v2 family")
	handler, err := NewFencedGuardFamilyHandler(family, roles, limits)
	require.NoError(t, err)
	connect := serveFencedFamily(t, handler, pool, server)
	rpc := connect(authorized)
	first, second := GuardClient{RPC: rpc, LogNumber: 1}, GuardClient{RPC: rpc, LogNumber: 2}
	ctx := context.Background()
	c := checkpoint.Candidate{State: checkpoint.State{Origin: "oid/1.3.6.1.4.1.32473.1.0.1", Size: 1, Root: merkle.LeafHash([]byte("entry"))}, PreviousRoot: merkle.EmptyHash()}
	id, err := c.ID()
	require.NoError(t, err)
	digest, err := guard.ReserveDigest(id, c, nil)
	require.NoError(t, err)
	claim := effect.Claim{Generation: 1, ID: [32]byte{1}, Digest: digest, Kind: guard.ReserveEffectKind}
	_, err = (GuardClient{RPC: connect(foreign), LogNumber: 1}).ReserveFenced(ctx, claim, id, c, nil)
	require.Error(t, err)
	_, err = second.ReserveFenced(ctx, claim, id, c, nil)
	require.ErrorIs(t, err, checkpoint.ErrInvalid)
	reservation, err := first.ReserveFenced(ctx, claim, id, c, nil)
	require.NoError(t, err)
	require.Equal(t, c, reservation.Candidate)
	_, found, err := second.LookupFencedEffect(ctx, claim)
	require.NoError(t, err)
	require.False(t, found)
	confirmation, err := guard.ConfirmDigest(id)
	require.NoError(t, err)
	_, err = first.ConfirmFenced(ctx, effect.Claim{Generation: 1, ID: [32]byte{2}, Digest: confirmation, Kind: guard.ConfirmEffectKind}, id)
	require.NoError(t, err)
	prior, err := first.ReserveFenced(ctx, claim, id, c, nil)
	require.NoError(t, err)
	require.Equal(t, reservation, prior)
	for _, path := range []string{"/internal/mtc/v2/guard/0/latest", "/internal/mtc/v2/guard/01/latest", "/internal/mtc/v2/guard/3/latest", "/internal/mtc/v2/guard/%31/latest", "/internal/mtc/guard/1/latest"} {
		var response reservationResponse
		_, err := rpc.call(ctx, http.MethodGet, path, nil, &response)
		require.Error(t, err, path)
	}
}

func TestFencedMirrorFamilyRPC(t *testing.T) {
	pool, server, foreign, authorized := testTLS(t)
	var ca, signer *cosign.Signer
	for _, item := range []struct {
		name string
		out  **cosign.Signer
	}{{"oid/1.3.6.1.4.1.32473.1", &ca}, {"oid/1.3.6.1.4.1.32473.2", &signer}} {
		key, err := mldsa.GenerateKey(mldsa.MLDSA44())
		require.NoError(t, err)
		*item.out, err = cosign.NewSigner(item.name, key)
		require.NoError(t, err)
	}
	dir := t.TempDir()
	const origin = "oid/1.3.6.1.4.1.32473.1.0.1"
	family, err := mirror.OpenFencedFamily(filepath.Join(dir, "log.db"), filepath.Join(dir, "state.db"), origin, ca.PublicName(), ca.Public(), signer, 2, 1, 1)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, family.Close()) })
	roles := RoleFingerprints{Guard: sha256.Sum256(foreign.Certificate[0]), Mirror: sha256.Sum256(authorized.Certificate[0])}
	limits := Limits{MaxBodyBytes: 32768, MaxConcurrent: 2}
	_, err = NewMirrorFamilyHandler(family, roles, limits)
	require.Error(t, err)
	handler, err := NewFencedMirrorFamilyHandler(family, roles, limits)
	require.NoError(t, err)
	connect := serveFencedFamily(t, handler, pool, server)
	rpc := connect(authorized)
	first := MirrorClient{RPC: rpc, LogNumber: 1, Origin: origin, PublicKey: signer.Public()}
	second := MirrorClient{RPC: rpc, LogNumber: 2, Origin: "oid/1.3.6.1.4.1.32473.1.0.2", PublicKey: signer.Public()}
	ctx := context.Background()
	state, err := second.StateFenced(ctx)
	require.NoError(t, err)
	require.Zero(t, state.Size)
	wire, err := merkle.MarshalLogEntry(merkle.LogEntry{Type: 1, Data: []byte("issued")})
	require.NoError(t, err)
	c := checkpoint.Candidate{State: checkpoint.State{Origin: origin, Size: 1, Root: merkle.LeafHash(wire)}, PreviousRoot: merkle.EmptyHash()}
	caSignature, err := ca.Sign(origin, 42, 0, 1, c.Root)
	require.NoError(t, err)
	records := []ledger.Record{{RequestID: [32]byte{1}, Wire: wire}}
	digest, err := mirror.ApplyDigest(c, records, nil, caSignature)
	require.NoError(t, err)
	claim := effect.Claim{Generation: 1, ID: [32]byte{1}, Digest: digest, Kind: mirror.ApplyEffectKind}
	wrong := first
	wrong.RPC = connect(foreign)
	_, err = wrong.ApplyFenced(ctx, claim, c, records, nil, caSignature)
	require.Error(t, err)
	_, err = second.ApplyFenced(ctx, claim, c, records, nil, caSignature)
	require.Error(t, err)
	signature, err := first.ApplyFenced(ctx, claim, c, records, nil, caSignature)
	require.NoError(t, err)
	_, found, err := second.LookupFencedEffect(ctx, claim)
	require.NoError(t, err)
	require.False(t, found)
	require.NoError(t, first.VerifyCandidateFenced(ctx, c))
	digest, err = mirror.SubtreeDigest(c.State, signature, 0, 1, c.Root, nil)
	require.NoError(t, err)
	_, err = first.SignSubtreeFenced(ctx, effect.Claim{Generation: 1, ID: [32]byte{2}, Digest: digest, Kind: mirror.SubtreeEffectKind}, c.State, signature, 0, 1, c.Root, nil)
	require.NoError(t, err)
	prior, err := first.ApplyFenced(ctx, claim, c, records, nil, caSignature)
	require.NoError(t, err)
	require.Equal(t, signature, prior)
	for _, path := range []string{"/internal/mtc/v2/mirror/0/state", "/internal/mtc/v2/mirror/01/state", "/internal/mtc/v2/mirror/3/state", "/internal/mtc/mirror/1/state"} {
		var response stateResponse
		_, err := rpc.call(ctx, http.MethodGet, path, nil, &response)
		require.Error(t, err, path)
	}
}

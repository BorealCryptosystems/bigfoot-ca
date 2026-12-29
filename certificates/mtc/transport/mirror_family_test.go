// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/mirror"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/stretchr/testify/require"
)

func TestMirrorFamilyRPC(t *testing.T) {
	pool, serverCert, wrongClient, caClient := testTLS(t)
	var ca, signer *cosign.Signer
	for _, item := range []struct {
		name   string
		target **cosign.Signer
	}{
		{"oid/1.3.6.1.4.1.32473.1", &ca},
		{"oid/1.3.6.1.4.1.32473.2", &signer},
	} {
		key, err := mldsa.GenerateKey(mldsa.MLDSA44())
		require.NoError(t, err)
		*item.target, err = cosign.NewSigner(item.name, key)
		require.NoError(t, err)
	}
	dir := t.TempDir()
	const origin = "oid/1.3.6.1.4.1.32473.1.0.1"
	family, err := mirror.OpenFamily(filepath.Join(dir, "log.db"), filepath.Join(dir, "state.db"),
		origin, ca.PublicName(), ca.Public(), signer, 2, 1, 1)
	require.NoError(t, err)
	defer family.Close()
	roles := RoleFingerprints{
		Guard:  sha256.Sum256(wrongClient.Certificate[0]),
		Mirror: sha256.Sum256(caClient.Certificate[0]),
	}
	handler, err := NewMirrorFamilyHandler(family, roles, Limits{MaxBodyBytes: 32768, MaxConcurrent: 2})
	require.NoError(t, err)
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{serverCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pool,
	}
	server.StartTLS()
	defer server.Close()
	connect := func(identity tls.Certificate, number uint16, origin string) MirrorClient {
		rpc, err := NewClient(server.URL, &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{identity}},
			ClientOptions{Timeout: 300 * time.Second, MaxRequestBytes: 32768, MaxResponseBytes: 32768})
		require.NoError(t, err)
		t.Cleanup(rpc.http.CloseIdleConnections)
		return MirrorClient{RPC: rpc, LogNumber: number, Origin: origin, PublicKey: signer.Public()}
	}
	first := connect(caClient, 1, origin)
	second := connect(caClient, 2, "oid/1.3.6.1.4.1.32473.1.0.2")
	ctx := context.Background()
	state, err := second.State(ctx)
	require.NoError(t, err)
	require.Zero(t, state.Size)
	wire, err := merkle.MarshalLogEntry(merkle.LogEntry{Type: 1, Data: []byte("issued")})
	require.NoError(t, err)
	c := checkpoint.Candidate{
		State:        checkpoint.State{Origin: first.Origin, Size: 1, Root: merkle.LeafHash(wire)},
		PreviousRoot: merkle.EmptyHash(),
	}
	caSignature, err := ca.Sign(c.Origin, 42, 0, c.Size, c.Root)
	require.NoError(t, err)
	records := []ledger.Record{{RequestID: [32]byte{1}, Wire: wire}}
	_, err = second.Apply(ctx, c, records, nil, caSignature)
	require.Error(t, err, "cross-log request")
	_, err = connect(wrongClient, 1, origin).Apply(ctx, c, records, nil, caSignature)
	require.Error(t, err, "wrong mTLS role")
	_, _, found, err := first.LatestSignature(ctx)
	require.NoError(t, err)
	require.False(t, found)
	firstSignature, err := first.Apply(ctx, c, records, nil, caSignature)
	require.NoError(t, err)
	_, err = first.SignSubtree(ctx, c.State, firstSignature, 0, 1, c.Root, nil)
	require.NoError(t, err)
	var refreshed signatureResponse
	_, err = first.RPC.call(ctx, http.MethodPost, first.path("public/refresh"),
		localRefreshRequest{Version: rpcVersion, State: c.State, CA: caSignature}, &refreshed)
	require.NoError(t, err)
	require.NoError(t, cosign.Verify(signer.Public(), refreshed.Signature, c.Origin, 0, 1, c.Root))
	next := c
	next.Origin = second.Origin
	nextCA, err := ca.Sign(next.Origin, 43, 0, 1, next.Root)
	require.NoError(t, err)
	_, err = second.Apply(ctx, next, records, nil, nextCA)
	require.NoError(t, err)
	_, original, found, err := first.LatestSignature(ctx)
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, firstSignature, original)
	for _, path := range []string{"/internal/mtc/mirror/0/state", "/internal/mtc/mirror/01/state", "/internal/mtc/mirror/3/state"} {
		var response stateResponse
		status, err := first.RPC.call(ctx, http.MethodGet, path, nil, &response)
		require.Error(t, err)
		require.Equal(t, http.StatusBadRequest, status)
	}
	_, err = connect(caClient, 0, origin).State(ctx)
	require.Error(t, err, "no implicit current-log route")
}

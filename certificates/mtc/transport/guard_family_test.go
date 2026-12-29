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
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/guard"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/stretchr/testify/require"
)

// The target is the production handler over real mTLS and a real nosql store.
func TestGuardFamilyRPC(t *testing.T) {
	pool, serverCert, caClient, wrongClient := testTLS(t)
	family, err := guard.OpenFamily(filepath.Join(t.TempDir(), "guard.db"),
		"oid/1.3.6.1.4.1.32473.1.0.1", 2, 1, 1)
	require.NoError(t, err)
	defer family.Close()
	roles := RoleFingerprints{
		Guard:  sha256.Sum256(caClient.Certificate[0]),
		Mirror: sha256.Sum256(wrongClient.Certificate[0]),
	}
	handler, err := NewGuardFamilyHandler(family, roles, Limits{MaxBodyBytes: 4096, MaxConcurrent: 2})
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
	connect := func(identity tls.Certificate, number uint16) GuardClient {
		rpc, err := NewClient(server.URL, &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{identity}},
			ClientOptions{Timeout: 300 * time.Second, MaxRequestBytes: 4096, MaxResponseBytes: 4096})
		require.NoError(t, err)
		t.Cleanup(rpc.http.CloseIdleConnections)
		return GuardClient{RPC: rpc, LogNumber: number}
	}
	first, second := connect(caClient, 1), connect(caClient, 2)
	wrong := connect(wrongClient, 2)
	ctx := context.Background()
	for _, client := range []GuardClient{first, second} {
		_, found, err := client.Latest(ctx)
		require.NoError(t, err)
		require.False(t, found)
	}
	candidate := checkpoint.Candidate{
		State:        checkpoint.State{Origin: "oid/1.3.6.1.4.1.32473.1.0.1", Size: 1, Root: merkle.LeafHash([]byte("first"))},
		PreviousRoot: merkle.EmptyHash(),
	}
	id, err := candidate.ID()
	require.NoError(t, err)
	_, err = first.Reserve(ctx, id, candidate, nil)
	require.NoError(t, err)
	next := candidate
	next.Origin = "oid/1.3.6.1.4.1.32473.1.0.2"
	nextID, err := next.ID()
	require.NoError(t, err)
	_, err = second.Reserve(ctx, nextID, next, nil)
	require.ErrorIs(t, err, guard.ErrConflict)
	require.NoError(t, first.Confirm(ctx, id))
	_, err = wrong.Reserve(ctx, nextID, next, nil)
	require.Error(t, err)
	_, found, err := second.Latest(ctx)
	require.NoError(t, err)
	require.False(t, found)
	_, err = second.Reserve(ctx, id, candidate, nil)
	require.ErrorIs(t, err, checkpoint.ErrInvalid)
	_, err = second.Reserve(ctx, nextID, next, nil)
	require.NoError(t, err)
	require.NoError(t, second.Confirm(ctx, nextID))
	old, found, err := first.Lookup(ctx, id)
	require.NoError(t, err)
	require.True(t, found)
	require.True(t, old.Confirmed)
	_, found, err = second.Lookup(ctx, id)
	require.NoError(t, err)
	require.False(t, found)
	for _, path := range []string{"/internal/mtc/guard/0/latest", "/internal/mtc/guard/01/latest", "/internal/mtc/guard/3/latest"} {
		var response reservationResponse
		status, err := first.RPC.call(ctx, http.MethodGet, path, nil, &response)
		require.Error(t, err)
		require.Equal(t, http.StatusBadRequest, status)
	}
	_, _, err = connect(caClient, 0).Latest(ctx)
	require.Error(t, err, "family must not fall back to an implicit current log")
}

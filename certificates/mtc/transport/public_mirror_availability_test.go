// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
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

// A real persisted and cosigned checkpoint remains the authority for an
// immutable tile. The clock cases affect only in-memory publication metadata;
// the tests do not fabricate a signed checkpoint or simulate the mirror.
func TestPublicMirrorImmutableProofAvailability(t *testing.T) {
	const origin = "oid/1.3.6.1.4.1.32473.1.0.1"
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
	logPath, statePath := filepath.Join(dir, "log.db"), filepath.Join(dir, "state.db")
	replica, err := mirror.Open(logPath, statePath, origin, ca.PublicName(), ca.Public(), signer, 2, 1)
	require.NoError(t, err)
	defer func() { require.NoError(t, replica.Close()) }()
	wire, err := merkle.MarshalLogEntry(merkle.LogEntry{Type: 1, Data: []byte("issued")})
	require.NoError(t, err)
	root := merkle.LeafHash(wire)
	candidate := checkpoint.Candidate{
		State:        checkpoint.State{Origin: origin, Size: 1, Root: root},
		PreviousRoot: merkle.EmptyHash(),
	}
	caSignature, err := ca.Sign(origin, 42, 0, 1, root)
	require.NoError(t, err)
	_, err = replica.Apply(candidate, []ledger.Record{{RequestID: [32]byte{1}, Wire: wire}}, nil, caSignature)
	require.NoError(t, err)
	public, err := NewPublicMirrorDistribution(replica, 65535, 2, time.Hour, "/mirror")
	require.NoError(t, err)
	server := httptest.NewTLSServer(public.Handler())
	defer server.Close()
	client := server.Client()
	client.Timeout = 300 * time.Second
	defer client.CloseIdleConnections()
	request := func(t *testing.T, method, resource string, want int, content []byte) {
		t.Helper()
		req, err := http.NewRequest(method, server.URL+public.prefix+resource, nil)
		require.NoError(t, err)
		response, err := client.Do(req)
		require.NoError(t, err)
		defer response.Body.Close()
		body, err := io.ReadAll(io.LimitReader(response.Body, 65536))
		require.NoError(t, err)
		require.Equal(t, want, response.StatusCode, resource)
		if want == http.StatusOK {
			require.Equal(t, content, body)
			if resource != "checkpoint" {
				require.Equal(t, "public, max-age=31536000, immutable", response.Header.Get("Cache-Control"))
			}
		}
	}
	request(t, http.MethodGet, "tile/0/000.p/1", http.StatusServiceUnavailable, nil)
	require.NoError(t, public.Promote(context.Background()))
	active := public.snapshot.Load()
	require.NotNil(t, active)
	request(t, http.MethodGet, "checkpoint", http.StatusOK, active.note)
	filesBefore := map[string][32]byte{}
	for _, path := range []string{logPath, statePath} {
		data, err := os.ReadFile(path)
		require.NoError(t, err)
		filesBefore[path] = sha256.Sum256(data)
	}
	bundle := binary.BigEndian.AppendUint16(nil, uint16(len(wire)))
	bundle = append(bundle, wire...)
	for _, item := range []struct {
		name   string
		change func(*publicSnapshot)
	}{
		{"expired-promotion", func(s *publicSnapshot) { s.promotedAt = time.Now().Add(-2 * time.Hour) }},
		{"clock-before-promotion", func(s *publicSnapshot) { s.promotedAt = time.Now().Add(time.Hour) }},
		{"expired-signature-pair", func(s *publicSnapshot) {
			old := time.Now().Add(-2 * time.Hour)
			s.local = &localTimes{ca: old, mirror: old}
		}},
	} {
		t.Run(item.name, func(t *testing.T) {
			snapshot := *active
			item.change(&snapshot)
			public.snapshot.Store(&snapshot)
			request(t, http.MethodGet, "checkpoint", http.StatusServiceUnavailable, nil)
			request(t, http.MethodGet, "tile/0/000.p/1", http.StatusOK, root[:])
			request(t, http.MethodGet, "tile/entries/000.p/1", http.StatusOK, bundle)
			request(t, http.MethodGet, "tile/0/000.p/2", http.StatusServiceUnavailable, nil)
			request(t, http.MethodGet, "tile/0/000.p/1?other=1", http.StatusNotFound, nil)
			request(t, http.MethodPost, "tile/0/000.p/1", http.StatusNotFound, nil)
		})
	}
	for path, before := range filesBefore {
		data, err := os.ReadFile(path)
		require.NoError(t, err)
		require.Equal(t, before, sha256.Sum256(data), "GET must not alter the stores")
	}
	storedNote, err := replica.CheckpointNote()
	require.NoError(t, err)
	require.True(t, bytes.Equal(active.note, storedNote), "original signatures remain exact")
}

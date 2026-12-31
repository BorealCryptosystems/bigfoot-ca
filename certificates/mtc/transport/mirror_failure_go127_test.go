// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package transport

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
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

// Split the actual inbound body at the upload header. Reading the next
// byte (or EOF for finalization) happens after the handler read Pending.
type splitUpload struct {
	io.ReadCloser
	remaining int
	once      sync.Once
	between   func()
}

func (r *splitUpload) Read(p []byte) (int, error) {
	if r.remaining > 0 {
		n, err := r.ReadCloser.Read(p[:min(r.remaining, len(p))])
		r.remaining -= n
		if n > 0 && err == io.EOF {
			err = nil
		}
		return n, err
	}
	r.once.Do(r.between)
	return r.ReadCloser.Read(p)
}

func TestMirrorFailureClassification(t *testing.T) {
	for _, scenario := range []string{"stage_integrity", "pending", "latest", "package_storage", "package_race", "final_storage", "final_race", "final_integrity", "subtree_storage", "subtree_proof"} {
		t.Run(scenario, func(t *testing.T) { checkMirrorFailure(t, scenario) })
	}
}

func checkMirrorFailure(t *testing.T, scenario string) {
	const caName = "oid/1.3.6.1.4.1.32473.1"
	const origin = caName + ".0.0"
	signer := func(name string) *cosign.Signer {
		key, err := mldsa.GenerateKey(mldsa.MLDSA44())
		require.NoError(t, err)
		s, err := cosign.NewSigner(name, key)
		require.NoError(t, err)
		return s
	}
	ca, cosigner := signer(caName), signer("oid/1.3.6.1.4.1.32473.2")
	dir := t.TempDir()
	logPath, statePath := filepath.Join(dir, "log"), filepath.Join(dir, "state")
	open := func() *mirror.Replica {
		r, err := mirror.Open(logPath, statePath, origin, caName, ca.Public(), cosigner, 4, 4)
		require.NoError(t, err)
		return r
	}
	entry, err := merkle.MarshalLogEntry(merkle.LogEntry{Type: 1, Data: []byte("entry")})
	require.NoError(t, err)
	entries := [][]byte{entry}
	c := checkpoint.Candidate{State: checkpoint.State{Origin: origin, Size: 1, Root: merkle.LeafHash(entry)}, PreviousRoot: merkle.EmptyHash()}
	sig, err := ca.Sign(origin, 42, 0, 1, c.Root)
	require.NoError(t, err)
	note, err := cosign.NoteText(origin, 1, c.Root)
	require.NoError(t, err)
	r := open()
	if scenario != "stage_integrity" && scenario != "pending" {
		require.NoError(t, r.StageCheckpoint(c, nil, sig))
	}
	// A package may already have committed in the journal before the
	// independent control store is finalized. Reopen the real stores.
	if strings.HasPrefix(scenario, "final_") || scenario == "stage_integrity" {
		require.NoError(t, r.Close())
		j, err := ledger.Open(logPath, origin, 4)
		require.NoError(t, err)
		wire := entry
		if scenario == "final_integrity" {
			wire, err = merkle.MarshalLogEntry(merkle.LogEntry{Type: 1, Data: []byte("other")})
			require.NoError(t, err)
		}
		require.NoError(t, j.AppendAuthenticatedPackage([]ledger.Record{{RequestID: ledger.MirrorRecordID(origin, 0, wire), Wire: wire}}))
		require.NoError(t, j.Close())
		r = open()
	}
	var ref cosign.Signature
	if strings.HasPrefix(scenario, "subtree_") || scenario == "latest" {
		var complete bool
		ref, _, complete, err = r.AddPackage(1, 0, entries, nil)
		require.NoError(t, err)
		require.True(t, complete)
		if scenario == "latest" {
			// The control store is readable, Pending is absent, but
			// LatestSignature must not trust a missing journal root.
			require.NoError(t, r.Close())
			logPath = filepath.Join(dir, "empty")
			r = open()
			_, _, found, err := r.Pending()
			require.NoError(t, err)
			require.False(t, found)
			_, _, _, err = r.LatestSignature()
			require.Error(t, err)
		}
	}
	var closeOnce sync.Once
	var closeErr error
	closeStore := func() error { closeOnce.Do(func() { closeErr = r.Close() }); return closeErr }
	defer func() { require.NoError(t, closeStore()) }()
	pool, serverCert, allowed, denied := testTLS(t)
	roles := RoleFingerprints{Mirror: sha256.Sum256(allowed.Certificate[0]), Guard: sha256.Sum256(denied.Certificate[0])}
	limits := Limits{MaxBodyBytes: 32768, MaxConcurrent: 4}
	handler, err := NewC2SPMirrorHandler(r, roles, limits)
	require.NoError(t, err)
	private, err := NewMirrorHandler(r, roles, limits)
	require.NoError(t, err)
	mux := http.NewServeMux()
	mux.Handle("/internal/", private)
	mux.Handle("/", handler)
	racing := strings.HasSuffix(scenario, "_race")
	split := racing || scenario == "package_storage" || scenario == "final_storage"
	outcome := make(chan error, 1)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if split {
			req.Body = &splitUpload{ReadCloser: req.Body, remaining: 2 + len(origin) + 8 + 8 + 2, between: func() {
				if !racing {
					outcome <- closeStore()
					return
				}
				_, _, complete, err := r.AddPackage(1, 0, entries, nil)
				if err == nil && !complete {
					err = errors.New("other upload did not commit")
				}
				outcome <- err
			}}
		}
		mux.ServeHTTP(w, req)
	}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{serverCert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool}
	server.StartTLS()
	defer server.Close()
	client := http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{allowed}}}}
	defer client.CloseIdleConnections()
	check := func(path, mime string, body []byte, status int, message string) {
		t.Helper()
		res, err := client.Post(server.URL+path, mime, bytes.NewReader(body))
		require.NoError(t, err)
		defer res.Body.Close()
		data, err := io.ReadAll(io.LimitReader(res.Body, 128))
		require.NoError(t, err)
		require.Equal(t, status, res.StatusCode)
		require.Equal(t, message+"\n", string(data))
	}
	if scenario == "pending" || scenario == "subtree_storage" {
		require.NoError(t, closeStore())
	}
	switch scenario {
	case "stage_integrity":
		_, err := r.State()
		require.NoError(t, err)
		require.ErrorIs(t, r.StageCheckpoint(c, nil, sig), ledger.ErrCorrupt)
		line, err := ca.NoteLine(sig)
		require.NoError(t, err)
		check("/add-checkpoint", "text/plain", bytes.Join([][]byte{[]byte("old 0\n\n"), note, {'\n'}, line}, nil), 500, "mirror unavailable")
	case "subtree_storage", "subtree_proof":
		hash := c.Root
		status, reason, rpc := 500, "mirror unavailable", "mirror unavailable"
		if scenario == "subtree_proof" {
			hash[0] ^= 1
			status, reason, rpc = 422, "invalid subtree proof", "subtree unavailable"
		}
		line, err := cosigner.NoteLine(ref)
		require.NoError(t, err)
		wire := []byte("subtree 0 1\n" + base64.StdEncoding.EncodeToString(hash[:]) + "\n\n")
		check("/sign-subtree", "text/plain", bytes.Join([][]byte{wire, note, {'\n'}, line}, nil), status, reason)
		body, err := json.Marshal(subtreeRequest{Version: rpcVersion, Reference: c.State, ReferenceSignature: ref, End: 1, Hash: hash})
		require.NoError(t, err)
		check("/internal/mtc/mirror/subtree", "application/json", body, status, rpc)
	default:
		body := encodeUpload(origin, 0, 1, entries, nil)
		if strings.HasPrefix(scenario, "final_") {
			body = encodeUpload(origin, 1, 1, nil, nil)
			body = body[:len(body)-1] // empty finalization has no proof byte
		}
		if racing {
			check("/add-entries", "application/octet-stream", body, 422, "invalid package")
		} else {
			check("/add-entries", "application/octet-stream", body, 500, "mirror unavailable")
		}
		if split {
			select {
			case err := <-outcome:
				require.NoError(t, err)
			default:
				t.Fatal("upload failed before the pending-state observation")
			}
		}
	}
}

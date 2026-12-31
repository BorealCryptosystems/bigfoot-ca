// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package transport

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/mirror"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

func encodeUpload(origin string, start, end uint64, entries [][]byte,
	proof []merkle.Hash,
) []byte {
	var body bytes.Buffer
	_ = binary.Write(&body, binary.BigEndian, uint16(len(origin)))
	body.WriteString(origin)
	_ = binary.Write(&body, binary.BigEndian, start)
	_ = binary.Write(&body, binary.BigEndian, end)
	_ = binary.Write(&body, binary.BigEndian, uint16(0))
	for _, entry := range entries {
		_ = binary.Write(&body, binary.BigEndian, uint16(len(entry)))
		body.Write(entry)
	}
	body.WriteByte(byte(len(proof)))
	for _, hash := range proof {
		body.Write(hash[:])
	}
	return body.Bytes()
}

func TestC2SPMirrorOverMutualTLS(t *testing.T) {
	dir := t.TempDir()
	origin := "oid/1.3.6.1.4.1.32473.1.0.0"
	caName := "oid/1.3.6.1.4.1.32473.1"
	pool, serverCert, allowed, denied := testTLS(t)
	caKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	caSigner, err := cosign.NewSigner(caName, caKey)
	if err != nil {
		t.Fatal(err)
	}
	mirrorKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	mirrorSigner, err := cosign.NewSigner("oid/1.3.6.1.4.1.32473.2", mirrorKey)
	if err != nil {
		t.Fatal(err)
	}
	replica, err := mirror.Open(filepath.Join(dir, "log.db"),
		filepath.Join(dir, "state.db"), origin, caName,
		caSigner.Public(), mirrorSigner, 300, 300)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if replica != nil {
			replica.Close()
		}
	}()
	roles := RoleFingerprints{
		Guard:  sha256.Sum256(denied.Certificate[0]),
		Mirror: sha256.Sum256(allowed.Certificate[0]),
	}
	handler, err := NewC2SPMirrorHandler(replica, roles,
		Limits{MaxBodyBytes: 32768, MaxConcurrent: 4})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{serverCert},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool,
	}
	server.StartTLS()
	defer server.Close()
	client := func(cert tls.Certificate) *http.Client {
		return &http.Client{
			Timeout: 5 * time.Second,
			Transport: &http.Transport{TLSClientConfig: &tls.Config{
				RootCAs: pool, Certificates: []tls.Certificate{cert},
			}},
		}
	}
	post := func(c *http.Client, path, contentType, encoding string,
		body []byte,
	) *http.Response {
		req, err := http.NewRequest(http.MethodPost, server.URL+path,
			bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", contentType)
		if encoding != "" {
			req.Header.Set("Content-Encoding", encoding)
		}
		response, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return response
	}
	entries := make([][]byte, 300)
	for i := range entries {
		entries[i], err = merkle.MarshalLogEntry(merkle.LogEntry{
			Type: 1, Data: []byte{byte(i >> 8), byte(i)},
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	tree, err := merkle.NewTree(entries, 300)
	if err != nil {
		t.Fatal(err)
	}
	caSignature, err := caSigner.Sign(origin, 42, 0, 300, tree.Root())
	if err != nil {
		t.Fatal(err)
	}
	note, err := cosign.NoteText(origin, 300, tree.Root())
	if err != nil {
		t.Fatal(err)
	}
	line, err := caSigner.NoteLine(caSignature)
	if err != nil {
		t.Fatal(err)
	}
	checkpointRequest := append([]byte("old 0\n\n"), note...)
	checkpointRequest = append(checkpointRequest, '\n')
	checkpointRequest = append(checkpointRequest, line...)
	for _, invalid := range []struct {
		name    string
		payload []byte
	}{
		{"duplicate", bytes.Join([][]byte{checkpointRequest, line}, nil)},
		{"space", bytes.Join([][]byte{checkpointRequest, []byte("— unknown AA ==\n")}, nil)},
	} {
		t.Run("refused_note/"+invalid.name, func(t *testing.T) {
			r := post(client(allowed), "/add-checkpoint", "text/plain", "", invalid.payload)
			defer r.Body.Close()
			body, err := io.ReadAll(io.LimitReader(r.Body, 64))
			if err != nil || r.StatusCode != http.StatusForbidden || string(body) != "invalid checkpoint signature\n" {
				t.Fatalf("malformed checkpoint: status %d, error %v", r.StatusCode, err)
			}
		})
	}
	if response := post(client(denied), "/add-checkpoint", "text/plain", "",
		checkpointRequest); response.StatusCode != http.StatusForbidden {
		response.Body.Close()
		t.Fatalf("wrong role: %d", response.StatusCode)
	} else {
		response.Body.Close()
	}
	if response := post(client(allowed), "/add-checkpoint", "text/plain", "",
		checkpointRequest); response.StatusCode != http.StatusOK {
		response.Body.Close()
		t.Fatalf("stage checkpoint: %d", response.StatusCode)
	} else {
		response.Body.Close()
	}
	for _, malformed := range [][]byte{
		append([]byte{byte(len(origin))}, []byte(origin)...),
		{1, 0},
	} {
		response := post(client(allowed), "/add-entries", "application/octet-stream", "", malformed)
		response.Body.Close()
		if response.StatusCode != http.StatusBadRequest {
			t.Fatalf("malformed origin length: %d", response.StatusCode)
		}
	}
	proof1, err := tree.ConsistencyProof(0, 256, 300)
	if err != nil {
		t.Fatal(err)
	}
	badEntries := append([][]byte(nil), entries[:256]...)
	badEntries[0], err = merkle.MarshalLogEntry(merkle.LogEntry{Type: 1, Data: []byte("bad")})
	if err != nil {
		t.Fatal(err)
	}
	if response := post(client(allowed), "/add-entries", "application/octet-stream", "",
		encodeUpload(origin, 0, 300, badEntries, proof1)); response.StatusCode != http.StatusUnprocessableEntity {
		response.Body.Close()
		t.Fatalf("substituted package: %d", response.StatusCode)
	} else {
		response.Body.Close()
	}
	response := post(client(allowed), "/add-entries", "application/octet-stream", "",
		encodeUpload(origin, 0, 300, entries[:256], proof1))
	if response.StatusCode != http.StatusAccepted {
		response.Body.Close()
		t.Fatalf("prefix upload: %d", response.StatusCode)
	}
	response.Body.Close()
	proof2, err := tree.ConsistencyProof(256, 300, 300)
	if err != nil {
		t.Fatal(err)
	}
	var compressed bytes.Buffer
	zipper := gzip.NewWriter(&compressed)
	if _, err := zipper.Write(encodeUpload(origin, 256, 300, entries[256:], proof2)); err != nil {
		t.Fatal(err)
	}
	if err := zipper.Close(); err != nil {
		t.Fatal(err)
	}
	response = post(client(allowed), "/add-entries", "application/octet-stream",
		"gzip", compressed.Bytes())
	if response.StatusCode != http.StatusOK {
		response.Body.Close()
		t.Fatalf("final upload: %d", response.StatusCode)
	}
	response.Body.Close()
	sameCheckpoint := append([]byte("old 300\n\n"), note...)
	sameCheckpoint = append(sameCheckpoint, '\n')
	sameCheckpoint = append(sameCheckpoint, line...)
	response = post(client(allowed), "/add-checkpoint", "text/plain", "",
		sameCheckpoint)
	if response.StatusCode != http.StatusOK {
		response.Body.Close()
		t.Fatalf("identical checkpoint retry: %d", response.StatusCode)
	}
	response.Body.Close()
	alteredRoot := merkle.LeafHash([]byte("conflicting checkpoint"))
	alteredSignature, err := caSigner.Sign(origin, 43, 0, 300, alteredRoot)
	if err != nil {
		t.Fatal(err)
	}
	alteredNote, err := cosign.NoteText(origin, 300, alteredRoot)
	if err != nil {
		t.Fatal(err)
	}
	alteredLine, err := caSigner.NoteLine(alteredSignature)
	if err != nil {
		t.Fatal(err)
	}
	conflictingCheckpoint := append([]byte("old 300\n\n"), alteredNote...)
	conflictingCheckpoint = append(conflictingCheckpoint, '\n')
	conflictingCheckpoint = append(conflictingCheckpoint, alteredLine...)
	response = post(client(allowed), "/add-checkpoint", "text/plain", "",
		conflictingCheckpoint)
	if response.StatusCode != http.StatusUnprocessableEntity {
		response.Body.Close()
		t.Fatalf("conflicting equal-size checkpoint: %d", response.StatusCode)
	}
	response.Body.Close()
	response = post(client(allowed), "/add-entries", "application/octet-stream",
		"gzip", compressed.Bytes())
	if response.StatusCode != http.StatusOK {
		response.Body.Close()
		t.Fatalf("completed upload retry: %d", response.StatusCode)
	}
	response.Body.Close()
	hash := sha256.Sum256([]byte(origin))
	prefix := "/" + hex.EncodeToString(hash[:])
	public, err := NewPublicMirrorDistribution(replica, 1<<20, 2, time.Minute, "/public")
	if err != nil {
		t.Fatal(err)
	}
	publicHandler := public.Handler()
	probe := func(method, resource string) *httptest.ResponseRecorder {
		t.Helper()
		recorder := httptest.NewRecorder()
		publicHandler.ServeHTTP(recorder, httptest.NewRequest(method, resource, nil))
		return recorder
	}
	publicPrefix := "/public" + prefix
	if got := probe(http.MethodGet, publicPrefix+"/checkpoint"); got.Code != http.StatusServiceUnavailable {
		t.Fatalf("unpromoted mirror exposed a checkpoint: %d", got.Code)
	}
	if err := public.Promote(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := probe(http.MethodGet, publicPrefix+"/checkpoint"); got.Code != http.StatusOK || !bytes.Contains(got.Body.Bytes(), note) {
		t.Fatalf("public mirror checkpoint: %d", got.Code)
	}
	if got := probe(http.MethodGet, publicPrefix+"/tile/0/000"); got.Code != http.StatusOK || got.Body.Len() != 256*32 {
		t.Fatalf("public mirror tile: %d, %d", got.Code, got.Body.Len())
	}
	if got := probe(http.MethodPost, publicPrefix+"/add-checkpoint"); got.Code != http.StatusNotFound {
		t.Fatalf("private mirror submission exposed publicly: %d", got.Code)
	}
	redirectProbe := httptest.NewRecorder()
	handler.ServeHTTP(redirectProbe,
		httptest.NewRequest(http.MethodGet, prefix+"/tile//0/000", nil))
	if redirectProbe.Code != http.StatusNotFound ||
		redirectProbe.Header().Get("Location") != "" {
		t.Fatalf("tiled resource redirected: %d", redirectProbe.Code)
	}
	for path, expected := range map[string]int{
		prefix + "/checkpoint":            0,
		prefix + "/tile/0/000":            256 * 32,
		prefix + "/tile/0/001.p/44":       44 * 32,
		prefix + "/tile/entries/001.p/44": 44 * (len(entries[0]) + 2),
	} {
		got, err := client(allowed).Get(server.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		data, readErr := io.ReadAll(got.Body)
		got.Body.Close()
		if readErr != nil || got.StatusCode != http.StatusOK ||
			(expected != 0 && len(data) != expected) {
			t.Fatalf("monitor %s: status=%d bytes=%d err=%v", path,
				got.StatusCode, len(data), readErr)
		}
		if expected == 0 {
			state, _, parseErr := cosign.ParseCheckpointNote(data,
				origin, caName, caSigner.Public())
			if parseErr != nil || state.Size != 300 || state.Root != tree.Root() {
				t.Fatalf("served checkpoint: %v, %v", state, parseErr)
			}
		}
	}
	_, mirrorSignature, found, err := replica.LatestSignature()
	if err != nil || !found {
		t.Fatalf("mirror signature: %v", err)
	}
	if mirrorSignature.Timestamp == 0 {
		t.Fatal("mirror checkpoint has no positive timestamp")
	}
	mirrorLine, err := mirrorSigner.NoteLine(mirrorSignature)
	if err != nil {
		t.Fatal(err)
	}
	reference := append(append([]byte(nil), note...), '\n')
	reference = append(reference, mirrorLine...)
	subtree, err := tree.SubtreeHash(256, 300)
	if err != nil {
		t.Fatal(err)
	}
	subtreeRequest := []byte("subtree 256 300\n" +
		base64.StdEncoding.EncodeToString(subtree[:]) + "\n")
	for _, hash := range proof2 {
		subtreeRequest = append(subtreeRequest,
			[]byte(base64.StdEncoding.EncodeToString(hash[:])+"\n")...)
	}
	subtreeRequest = append(subtreeRequest, '\n')
	subtreeRequest = append(subtreeRequest, reference...)
	response = post(client(allowed), "/sign-subtree", "text/plain", "",
		subtreeRequest)
	signatureBody, readErr := io.ReadAll(response.Body)
	response.Body.Close()
	if readErr != nil || response.StatusCode != http.StatusOK {
		t.Fatalf("subtree status=%d body=%q err=%v", response.StatusCode,
			signatureBody, readErr)
	}
	signatureBytes, err := base64.StdEncoding.Strict().DecodeString(
		string(bytes.TrimSuffix(signatureBody, []byte{'\n'})))
	if err != nil || cosign.Verify(mirrorSigner.Public(), cosign.Signature{
		Name: mirrorSigner.PublicName(), Bytes: signatureBytes,
	}, origin, 256, 300, subtree) != nil {
		t.Fatalf("subtree signature: %v", err)
	}

	t.Run("unavailable_store", func(t *testing.T) {
		caller := client(allowed)
		defer caller.CloseIdleConnections()
		check := func(data []byte, status int, message string) {
			t.Helper()
			res, err := caller.Post(server.URL+"/add-checkpoint", "text/plain", bytes.NewReader(data))
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			body, err := io.ReadAll(io.LimitReader(res.Body, 128))
			if err != nil || res.StatusCode != status || string(body) != message {
				t.Fatalf("checkpoint response: got %d, expected %d, read error %v", res.StatusCode, status, err)
			}
		}
		check(checkpointRequest, http.StatusConflict, "300\n")
		// Shut down the actual NoSQL stores while the authenticated
		// listener remains reachable. Do not fabricate a driver error.
		if err := replica.Close(); err != nil {
			t.Fatal(err)
		}
		closed := replica
		replica = nil
		if _, err := closed.State(); err == nil {
			t.Fatal("closed mirror still reads a checkpoint")
		}
		check([]byte("old 00\n\n"), http.StatusBadRequest, "invalid checkpoint request\n")
		check(bytes.Replace(sameCheckpoint, []byte(origin), []byte("unknown"), 1), http.StatusNotFound, "404 page not found\n")
		check(bytes.Join([][]byte{sameCheckpoint, line}, nil), http.StatusForbidden, "invalid checkpoint signature\n")
		check(sameCheckpoint, http.StatusInternalServerError, "mirror unavailable\n")
	})
}

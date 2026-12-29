// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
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

func TestPublicMirrorFamilyDistribution(t *testing.T) {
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
	const origin = "oid/1.3.6.1.4.1.32473.1.0.1"
	open := func() *mirror.Family {
		family, err := mirror.OpenFamily(logPath, statePath, origin, ca.PublicName(), ca.Public(), signer, 3, 1, 1)
		require.NoError(t, err)
		return family
	}
	family := open()
	defer func() { require.NoError(t, family.Close()) }()
	public, err := NewPublicMirrorFamilyDistribution(family, 65535, 2, time.Hour, "/mirror")
	require.NoError(t, err)
	for _, prefix := range []string{"relative", "/trailing/", "/../bad"} {
		_, err := NewPublicMirrorFamilyDistribution(family, 65535, 2, time.Hour, prefix)
		require.Error(t, err)
	}
	_, err = NewPublicMirrorFamilyDistribution(nil, 65535, 2, time.Hour, "")
	require.Error(t, err)
	server := httptest.NewTLSServer(public.Handler())
	defer func() { server.Close() }()
	client := server.Client()
	client.Timeout = 300 * time.Second
	defer func() { client.CloseIdleConnections() }()
	request := func(method, target string, status int, expected []byte) {
		t.Helper()
		req, err := http.NewRequest(method, server.URL+target, nil)
		require.NoError(t, err)
		response, err := client.Do(req)
		require.NoError(t, err)
		defer response.Body.Close()
		body, err := io.ReadAll(io.LimitReader(response.Body, 65536))
		require.NoError(t, err)
		require.Equal(t, status, response.StatusCode, target)
		if status == http.StatusOK {
			require.Equal(t, expected, body)
		}
	}
	address := func(number int) string {
		origin := fmt.Sprintf("oid/1.3.6.1.4.1.32473.1.0.%d", number)
		return fmt.Sprintf("/mirror/%x/", sha256.Sum256([]byte(origin)))
	}
	request(http.MethodGet, address(1)+"checkpoint", http.StatusServiceUnavailable, nil)
	wire, err := merkle.MarshalLogEntry(merkle.LogEntry{Type: 1, Data: []byte("issued")})
	require.NoError(t, err)
	root := merkle.LeafHash(wire)
	for number := 1; number <= 2; number++ {
		log, err := family.Log(uint16(number))
		require.NoError(t, err)
		state, err := log.State()
		require.NoError(t, err)
		candidate := checkpoint.Candidate{
			State:        checkpoint.State{Origin: state.Origin, Size: 1, Root: root},
			PreviousRoot: merkle.EmptyHash(),
		}
		caSignature, err := ca.Sign(state.Origin, 42, 0, 1, root)
		require.NoError(t, err)
		_, err = log.Apply(candidate, []ledger.Record{{RequestID: [32]byte{byte(number)}, Wire: wire}}, nil, caSignature)
		require.NoError(t, err)
	}
	request(http.MethodGet, address(1)+"tile/0/000.p/1", http.StatusServiceUnavailable, nil)
	require.NoError(t, public.Promote(context.Background()))
	reader, err := family.Reader(1)
	require.NoError(t, err)
	first, found, err := reader.PublicPrefix()
	require.NoError(t, err)
	require.True(t, found)
	request(http.MethodGet, address(1)+"checkpoint", http.StatusOK, first.Note)
	server.Close()
	client.CloseIdleConnections()
	require.NoError(t, family.Close())
	family = open()
	public, err = NewPublicMirrorFamilyDistribution(family, 65535, 2, time.Nanosecond, "/mirror")
	require.NoError(t, err)
	server = httptest.NewTLSServer(public.Handler())
	client = server.Client()
	client.Timeout = 300 * time.Second
	before := map[string][32]byte{}
	for _, path := range []string{logPath, statePath} {
		data, err := os.ReadFile(path)
		require.NoError(t, err)
		before[path] = sha256.Sum256(data)
	}
	bundle := binary.BigEndian.AppendUint16(nil, uint16(len(wire)))
	bundle = append(bundle, wire...)
	for number := 1; number <= 2; number++ {
		request(http.MethodGet, address(number)+"checkpoint", http.StatusServiceUnavailable, nil)
		request(http.MethodGet, address(number)+"tile/0/000.p/1", http.StatusOK, root[:])
		request(http.MethodGet, address(number)+"tile/entries/000.p/1", http.StatusOK, bundle)
		request(http.MethodGet, address(number)+"tile/0/000.p/2", http.StatusServiceUnavailable, nil)
	}
	request(http.MethodGet, address(3)+"checkpoint", http.StatusServiceUnavailable, nil)
	request(http.MethodGet, strings.ToUpper(address(1))+"checkpoint", http.StatusNotFound, nil)
	request(http.MethodPost, address(1)+"checkpoint", http.StatusNotFound, nil)
	request(http.MethodGet, address(1)+"checkpoint?other=1", http.StatusNotFound, nil)
	request(http.MethodGet, "/mirror/not-a-hash/checkpoint", http.StatusNotFound, nil)
	for path, hash := range before {
		data, err := os.ReadFile(path)
		require.NoError(t, err)
		require.Equal(t, hash, sha256.Sum256(data), "GET must not mutate persistent publication")
	}
}

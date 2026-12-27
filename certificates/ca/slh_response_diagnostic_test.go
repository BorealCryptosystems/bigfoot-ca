// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
	"github.com/stretchr/testify/require"
)

// Preserve the actual business response but drop its last byte on the wire.
// The advertised length allows the HTTP transport to identify truncation.
type truncatedRevocationResponse struct {
	http.ResponseWriter
	status int
}

func (w *truncatedRevocationResponse) WriteHeader(status int) {
	w.status = status
}

func (w *truncatedRevocationResponse) Write(data []byte) (int, error) {
	if len(data) == 0 {
		return 0, nil
	}
	if w.status == 0 {
		w.status = http.StatusOK
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.ResponseWriter.WriteHeader(w.status)
	if _, err := w.ResponseWriter.Write(data[:len(data)-1]); err != nil {
		return 0, err
	}
	return len(data), nil
}

func TestSLHRevocationTruncatedResponse(t *testing.T) {
	profile, err := slhdsa.ProfileFor(slhdsa.SHA2_128f, slhdsa.Pure)
	require.NoError(t, err)
	f := newRevocationProfileFixture(t, profile.String(), false, revocationFixtureOptions{TruncateResponse: true})
	leaf, _, input := newSLHRevocationInput(t, f, profile)
	client, err := NewClient(f.client.base, WithTransport(f.client.http.Transport), WithTimeout(300*time.Second))
	require.NoError(t, err)
	body, err := api.BuildSLHProofV1Envelope(input)
	require.NoError(t, err)
	result, err := client.RevokeWithSLHProofV1(t.Context(), body, 1<<20, 1<<20)
	require.ErrorIs(t, err, io.ErrUnexpectedEOF)
	require.Nil(t, result)
	require.Equal(t, int64(1), f.posts.Load())
	require.Equal(t, int64(200), f.replyStatus.Load())
	_, err = f.store.Revocation(leaf.id)
	require.NoError(t, err)
}

func TestSLHProofResponseResources(t *testing.T) {
	for _, mode := range []string{"complete", "oversized", "closed"} {
		t.Run(mode, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "response.json")
			require.NoError(t, os.WriteFile(path, []byte(`{"status":"ok"}`), 0600))
			body, err := os.Open(path)
			require.NoError(t, err)
			limit := int64(100)
			if mode == "oversized" {
				limit = 1
			}
			if mode == "closed" {
				require.NoError(t, body.Close())
			}
			data, err := readSLHProofResponse(body, limit)
			if mode == "complete" {
				require.NoError(t, err)
				require.JSONEq(t, `{"status":"ok"}`, string(data))
			} else {
				require.Error(t, err)
				require.Nil(t, data)
				if mode == "closed" {
					require.ErrorIs(t, err, os.ErrClosed)
				} else {
					require.ErrorContains(t, err, "exceeds its limit")
				}
			}
			_, err = body.Read(make([]byte, 1))
			require.ErrorIs(t, err, os.ErrClosed)
			if mode == "closed" {
				// A complete read must not hide a real resource-close error.
				closedResource := struct {
					io.Reader
					io.Closer
				}{Reader: bytes.NewReader([]byte(`{"status":"ok"}`)), Closer: body}
				data, err = readSLHProofResponse(closedResource, 100)
				require.ErrorIs(t, err, os.ErrClosed)
				require.Nil(t, data)
			}
		})
	}
	// A real pipe transports a partial body and the cancellation cause.
	reader, writer := io.Pipe()
	done := make(chan error, 1)
	go func() {
		_, err := writer.Write([]byte(`{"status":`))
		if err != nil {
			done <- err
			return
		}
		done <- writer.CloseWithError(context.Canceled)
	}()
	data, err := readSLHProofResponse(reader, 100)
	require.ErrorIs(t, err, context.Canceled)
	require.Nil(t, data)
	require.NoError(t, <-done)
}

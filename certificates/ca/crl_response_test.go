// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"errors"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/errs"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
)

// The real HTTPS exchange and body read are unchanged. Closing adds a real
// closed-file error to demonstrate diagnostic propagation at the E/S boundary.
type crlCloseFaultTransport struct {
	inner  http.RoundTripper
	closed *os.File
	closes *atomic.Int64
}

func (t crlCloseFaultTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	response, err := t.inner.RoundTrip(request)
	if err == nil {
		response.Body = crlCloseFaultBody{ReadCloser: response.Body, closed: t.closed, closes: t.closes}
	}
	return response, err
}

type crlCloseFaultBody struct {
	io.ReadCloser
	closed *os.File
	closes *atomic.Int64
}

func (b crlCloseFaultBody) Close() error {
	b.closes.Add(1)
	return errors.Join(b.ReadCloser.Close(), b.closed.Close())
}

func TestLegacyCRLCloseDiagnostic(t *testing.T) {
	f := newRevocationProfileFixture(t, "", false, revocationFixtureOptions{PublicationTLS: true, LegacyPublication: true})
	file, err := os.Create(filepath.Join(t.TempDir(), "closed-resource"))
	require.NoError(t, err)
	require.NoError(t, file.Close())
	closes := new(atomic.Int64)
	transport := crlCloseFaultTransport{inner: f.client.http.Transport, closed: file, closes: closes}
	client, err := NewClient(f.client.base, WithNoDefaultIdentity(), WithTransport(transport))
	require.NoError(t, err)
	before := f.crlGets.Load()
	data, err := client.CRLWithContext(t.Context())
	require.ErrorIs(t, err, os.ErrClosed)
	require.Nil(t, data)
	require.Equal(t, int64(1), closes.Load())
	require.Equal(t, before+1, f.crlGets.Load())
}

func TestCRLResponseDiagnostics(t *testing.T) {
	for _, test := range []struct {
		name      string
		status    int
		media     []string
		body      []byte
		wantError bool
	}{
		{"accepted", 200, []string{"application/pkix-crl"}, []byte{1}, false},
		{"status", 503, []string{"application/pkix-crl"}, []byte("remote-sensitive-body"), true},
		{"redirect", 302, []string{"text/html"}, []byte{1}, true},
		{"media", 200, []string{"text/plain"}, []byte{1}, true},
		{"duplicate-media", 200, []string{"application/pkix-crl", "application/pkix-crl"}, []byte{1}, true},
		{"empty", 200, []string{"application/pkix-crl"}, nil, true},
		{"oversized", 200, []string{"application/pkix-crl"}, bytes.Repeat([]byte{1}, composite.MaxCompositeCRLDERBytes+1), true},
	} {
		t.Run(test.name, func(t *testing.T) {
			file, err := os.Create(filepath.Join(t.TempDir(), "body"))
			require.NoError(t, err)
			t.Cleanup(func() { _ = file.Close() })
			_, err = file.Write(test.body)
			require.NoError(t, err)
			_, err = file.Seek(0, io.SeekStart)
			require.NoError(t, err)
			response := &http.Response{StatusCode: test.status, Header: http.Header{"Content-Type": test.media}, Body: file}
			data, err := readCRLResponse(response)
			if test.wantError {
				require.Error(t, err)
				require.Nil(t, data)
				require.NotContains(t, err.Error(), "remote-sensitive-body")
			} else {
				require.NoError(t, err)
				require.Equal(t, test.body, data)
			}
			if test.status != 200 {
				var status *errs.Error
				require.ErrorAs(t, err, &status)
				require.Equal(t, test.status, status.StatusCode())
			}
			_, readErr := file.Read(make([]byte, 1))
			require.ErrorIs(t, readErr, os.ErrClosed)
		})
	}
	t.Run("status-read-close", func(t *testing.T) {
		file, err := os.Create(filepath.Join(t.TempDir(), "closed"))
		require.NoError(t, err)
		require.NoError(t, file.Close())
		data, err := readCRLResponse(&http.Response{StatusCode: 503, Body: file})
		require.Nil(t, data)
		require.ErrorIs(t, err, os.ErrClosed)
		var status *errs.Error
		require.ErrorAs(t, err, &status)
		require.Equal(t, 503, status.Status)
		require.Contains(t, err.Error(), "read ")
		require.Contains(t, err.Error(), "close ")
	})
}

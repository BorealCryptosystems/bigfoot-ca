// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ldp

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/stretchr/testify/require"
)

// A loopback TLS origin serves static public wire bytes. These tests exercise
// only the HTTP boundary. They neither authenticate the payload nor replace
// the tests against an actual journal and signed distribution service.
func TestClientV3HTTPS(t *testing.T) {
	query := RequestV3{Subtree: merkle.Interval{Start: 0, End: 1}}
	object := vectorRequest("descriptor")
	valid := objectVector(t, "descriptor")
	changed := bytes.Clone(valid)
	changed[8] ^= 1
	const content = "application/octet-stream"
	const limit = 1024
	behind := []byte(ErrServerBehind.Error() + "\n")
	cases := []struct {
		name    string
		status  int
		headers http.Header
		wire    []byte
		want    error
	}{
		{"ok", 200, nil, valid, nil},
		{"redirect", 307, http.Header{"Location": {"/deny"}}, valid, ErrRetrieval},
		{"encoded", 200, http.Header{"Content-Encoding": {"gzip"}}, valid, ErrRetrieval},
		{"ambiguousEncoding", 200, http.Header{"Content-Encoding": {"", "identity"}}, valid, ErrRetrieval},
		{"range", 200, http.Header{"Content-Range": {"bytes 0-111/120"}}, valid, ErrRetrieval},
		{"ambiguousType", 200, http.Header{"Content-Type": {content, "text/plain"}}, valid, ErrRetrieval},
		{"type", 200, http.Header{"Content-Type": {"text/plain"}}, valid, ErrRetrieval},
		{"partial", 206, nil, valid, ErrRetrieval},
		{"notfound", 404, nil, nil, ErrRetrieval},
		{"behind", 503, nil, behind, ErrServerBehind},
		{"notExact", 503, nil, behind[:len(behind)-1], ErrRetrieval},
		{"tooLong", 503, nil, append(bytes.Clone(behind), make([]byte, 65)...), ErrRetrieval},
		{"oversize", 200, nil, make([]byte, MaxObjectBytesV3+1), ErrLimit},
		{"snapshot", 200, nil, changed, ErrEncoding},
	}
	var requests, redirects atomic.Int64
	mux := http.NewServeMux()
	mux.HandleFunc("/deny", func(w http.ResponseWriter, r *http.Request) { redirects.Add(1); w.WriteHeader(410) })
	for _, tc := range cases {
		mux.HandleFunc("/"+tc.name+"/", func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			if r.Method != http.MethodGet || r.Header.Get("Accept") != content || r.Header.Get("Accept-Encoding") != "" {
				t.Error("unexpected request")
			}
			for _, header := range []string{"Cookie", "Range", "Authorization", "If-None-Match", "If-Modified-Since", "Referer"} {
				if len(r.Header.Values(header)) != 0 {
					t.Error("unexpected header", header)
				}
			}
			suffix := strings.TrimPrefix(r.RequestURI, "/"+tc.name+"/")
			if suffix != object.path() && suffix != "ldp?v=3&st=0&ed=1" {
				t.Error("unexpected coordinates", suffix)
			}
			if tc.headers["Content-Type"] == nil {
				w.Header().Set("Content-Type", content)
			}
			for name, values := range tc.headers {
				for _, value := range values {
					w.Header().Add(name, value)
				}
			}
			w.WriteHeader(tc.status)
			_, _ = w.Write(tc.wire)
		})
	}
	origin := httptest.NewTLSServer(mux)
	defer origin.Close()
	policy := RetrievalPolicy{ExperimentalOID: "1.3.6.1.4.1.64829.2.99",
		AllowedCIDRs: []string{"127.0.0.1/32", "::1/128"}, TLSRootsDER: [][]byte{origin.Certificate().Raw},
		MaxURIBytes: 512, MaxResponseBytes: limit, MaxLandmarkBytes: limit, MaxActiveLandmarks: 8,
		MaxProofs: 2, MaxHashesPerProof: 96, MaxSignatures: 4, TimeoutSeconds: 10, MaxCheckpointAgeSeconds: 60,
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			base := origin.URL + "/" + tc.name + "/ldp"
			policy.AllowedBaseURIs = []string{base}
			c, err := NewClient(policy)
			require.NoError(t, err)
			defer c.http.CloseIdleConnections()
			before := requests.Load()
			got, err := c.FetchObjectV3(t.Context(), base, object)
			if tc.want == nil {
				require.NoError(t, err)
				require.Equal(t, uint8(1), got.Status)
			} else {
				require.ErrorIs(t, err, tc.want)
				require.Equal(t, ObjectV3{}, got)
				_, err = c.FetchV3(t.Context(), base, query)
				require.ErrorIs(t, err, tc.want)
			}
			require.Equal(t, int64(0), redirects.Load())
			expected := before + 1
			if tc.want != nil {
				expected++
			}
			require.Equal(t, expected, requests.Load())
			_, err = c.FetchObjectV3(t.Context(), base+"/ldp", object)
			require.ErrorIs(t, err, ErrRetrieval)
			_, err = c.FetchV3(t.Context(), base+"/ldp", query)
			require.ErrorIs(t, err, ErrRetrieval)
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			timeout, stop := context.WithDeadline(t.Context(), time.Unix(1, 0))
			defer stop()
			for _, ended := range []context.Context{ctx, timeout} {
				_, err = c.FetchObjectV3(ended, base, object)
				require.ErrorIs(t, err, ended.Err())
				_, err = c.FetchV3(ended, base, query)
				require.ErrorIs(t, err, ended.Err())
			}
			require.Equal(t, expected, requests.Load())
		})
	}
}

func TestClientV3BodyCloseFailure(t *testing.T) {
	// A real OS file closed twice produces a close failure independent of the
	// successful body read. Neither bytes nor a lag declaration may escape it.
	for _, status := range []int{200, 503} {
		f, err := os.Create(filepath.Join(t.TempDir(), "closed"))
		require.NoError(t, err)
		require.NoError(t, f.Close())
		data := strings.NewReader(ErrServerBehind.Error() + "\n")
		r := &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/octet-stream"}},
			Body: struct {
				io.Reader
				io.Closer
			}{data, f}}
		body, err := readBodyV3(r, 1024)
		if !errors.Is(err, ErrRetrieval) || len(body) != 0 || data.Len() != 0 {
			t.Fatal(status, err)
		}
	}
}

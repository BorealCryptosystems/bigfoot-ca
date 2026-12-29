// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
)

// Largest d for which d + floor(d/16) + 1024 is below MaxInt64.
const largestGzipDecodedLimit int64 = 8680820740569199795

func TestDistributionReadSeparateGzipAndDecodedLimits(t *testing.T) {
	const decodedLimit = 8192 // A full C2SP hash tile.
	payload := make([]byte, decodedLimit)
	for offset := 0; offset < len(payload); offset += sha256.Size {
		var counter [8]byte
		binary.BigEndian.PutUint64(counter[:], uint64(offset))
		digest := sha256.Sum256(counter[:])
		copy(payload[offset:], digest[:])
	}
	compressed := gzipBytes(t, payload)
	encodedLimit, err := gzipEncodedLimit(decodedLimit)
	if err != nil || int64(len(compressed)) <= decodedLimit ||
		int64(len(compressed)) > encodedLimit {
		t.Fatalf("incompressible fixture does not exercise the boundary: %d, %v",
			len(compressed), err)
	}
	const smallDecodedLimit = 1
	smallEncodedLimit, err := gzipEncodedLimit(smallDecodedLimit)
	if err != nil || smallEncodedLimit != 1025 {
		t.Fatalf("small encoded limit = %d, %v", smallEncodedLimit, err)
	}
	exactEncoded := paddedGzipBytes(t, []byte("x"), int(smallEncodedLimit))
	overEncoded := paddedGzipBytes(t, []byte("x"), int(smallEncodedLimit+1))

	var excessive bytes.Buffer
	for i := 0; int64(excessive.Len()) <= encodedLimit; i++ {
		writer := gzip.NewWriter(&excessive)
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if int64(excessive.Len()) <= encodedLimit {
		t.Fatalf("multi-member gzip length = %d, limit = %d",
			excessive.Len(), encodedLimit)
	}

	tests := []struct {
		name     string
		wire     []byte
		encoding string
		limit    int64
		want     []byte
	}{
		{name: "incompressible tile at decoded limit", wire: compressed,
			encoding: "gzip", limit: decodedLimit, want: payload},
		{name: "exact encoded limit", wire: exactEncoded,
			encoding: "gzip", limit: smallDecodedLimit, want: []byte("x")},
		{name: "one byte over encoded limit", wire: overEncoded,
			encoding: "gzip", limit: smallDecodedLimit},
		{name: "encoded limit exceeded", wire: excessive.Bytes(),
			encoding: "gzip", limit: decodedLimit},
		{name: "decoded limit exceeded", wire: gzipBytes(t, append(payload, 1)),
			encoding: "gzip", limit: decodedLimit},
		{name: "truncated gzip", wire: compressed[:len(compressed)-3],
			encoding: "gzip", limit: decodedLimit},
		{name: "unsupported encoding", wire: compressed,
			encoding: "br", limit: decodedLimit},
		{name: "identity at decoded limit", wire: payload,
			limit: decodedLimit, want: payload},
		{name: "identity over decoded limit", wire: append(payload, 1),
			limit: decodedLimit},
	}

	pool, certificate, _, _ := testTLS(t)
	type responseData struct {
		wire     []byte
		encoding string
	}
	var selected atomic.Pointer[responseData]
	var requests atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter,
		r *http.Request,
	) {
		requests.Add(1)
		if r.URL.Path != "/ca/1/tile/0/000" ||
			r.Header.Get("Accept-Encoding") != "gzip" {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		response := selected.Load()
		w.Header().Set("Content-Type", "application/octet-stream")
		if response.encoding != "" {
			w.Header().Set("Content-Encoding", response.encoding)
		}
		_, _ = w.Write(response.wire)
	}))
	server.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{certificate},
	}
	server.StartTLS()
	defer server.Close()
	rpc, err := NewPublicClient(server.URL+"/ca",
		&tls.Config{RootCAs: pool}, ClientOptions{
			Timeout:          time.Second,
			MaxRequestBytes:  1,
			MaxResponseBytes: decodedLimit,
		})
	if err != nil {
		t.Fatal(err)
	}
	client := DistributionClient{RPC: rpc}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			selected.Store(&responseData{wire: test.wire, encoding: test.encoding})
			got, err := client.read(context.Background(), "/1/tile/0/000",
				test.limit, "application/octet-stream")
			if test.want == nil {
				if !errors.Is(err, ErrRemote) {
					t.Fatalf("read error = %v, want ErrRemote", err)
				}
				return
			}
			if err != nil || !bytes.Equal(got, test.want) {
				t.Fatalf("read length = %d, error = %v", len(got), err)
			}
		})
	}
	before := requests.Load()
	if _, err := client.read(context.Background(), "/1/tile/0/000",
		largestGzipDecodedLimit+1, "application/octet-stream"); err != errInput ||
		requests.Load() != before {
		t.Fatalf("invalid encoded bound reached the network: %v", err)
	}
}

func TestGzipEncodedLimitRejectsOverflow(t *testing.T) {
	if _, err := gzipEncodedLimit(0); err == nil {
		t.Fatal("accepted zero decoded limit")
	}
	got, err := gzipEncodedLimit(largestGzipDecodedLimit)
	if err != nil || got != math.MaxInt64-1 {
		t.Fatalf("largest encodable limit = %d, %v", got, err)
	}
	if _, err := gzipEncodedLimit(largestGzipDecodedLimit + 1); err == nil {
		t.Fatal("accepted the first overflowing encoded limit")
	}
}

func TestPreparePublicTrustRejectsUnrepresentableGzipLimits(t *testing.T) {
	base := PublicDistributionClient{
		State: &truststate.Store{}, Timeout: time.Second,
		MaxPolicyBytes: 1, MaxCheckpointBytes: 8192,
		MaxLandmarkBytes: 8192, MaxEntryBundleBytes: 8192,
		MaxActiveLandmarks: 1, MaxTileRequests: 1,
		MaxCheckpointAge: time.Second,
	}
	tests := []struct {
		name string
		set  func(*PublicDistributionClient)
	}{
		{"checkpoint", func(c *PublicDistributionClient) {
			c.MaxCheckpointBytes = largestGzipDecodedLimit + 1
		}},
		{"landmarks", func(c *PublicDistributionClient) {
			c.MaxLandmarkBytes = largestGzipDecodedLimit + 1
		}},
		{"entry bundle", func(c *PublicDistributionClient) {
			c.MaxEntryBundleBytes = largestGzipDecodedLimit + 1
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			client := base
			test.set(&client)
			if _, err := client.preparePublicTrust(context.Background()); err != errInput {
				t.Fatalf("unrepresentable public limit: %v", err)
			}
		})
	}
}

func TestDistributionReadPrivateIdentityOnly(t *testing.T) {
	pool, certificate, _, _ := testTLS(t)
	privateGzip := gzipBytes(t, []byte("private"))
	var encoded atomic.Bool
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter,
		r *http.Request,
	) {
		if r.Header.Get("Accept-Encoding") != "identity" {
			http.Error(w, "bad encoding request", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		if encoded.Load() {
			w.Header().Set("Content-Encoding", "gzip")
			_, _ = w.Write(privateGzip)
			return
		}
		_, _ = w.Write([]byte("private"))
	}))
	server.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{certificate},
	}
	server.StartTLS()
	defer server.Close()
	rpc, err := NewClient(server.URL, &tls.Config{
		RootCAs: pool, Certificates: []tls.Certificate{certificate},
	}, ClientOptions{
		Timeout: time.Second, MaxRequestBytes: 1, MaxResponseBytes: 7,
	})
	if err != nil {
		t.Fatal(err)
	}
	client := DistributionClient{RPC: rpc}
	got, err := client.read(context.Background(), "/private", 7,
		"application/octet-stream")
	if err != nil || string(got) != "private" {
		t.Fatalf("identity response: %q, %v", got, err)
	}
	encoded.Store(true)
	if _, err := client.read(context.Background(), "/private", 7,
		"application/octet-stream"); !errors.Is(err, ErrRemote) {
		t.Fatalf("private gzip response: %v", err)
	}
}

func gzipBytes(t *testing.T, data []byte) []byte {
	t.Helper()
	var buffer bytes.Buffer
	writer := gzip.NewWriter(&buffer)
	if _, err := writer.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

func paddedGzipBytes(t *testing.T, data []byte, length int) []byte {
	t.Helper()
	padding := length - len(gzipBytes(t, data)) - 2
	if padding < 0 {
		t.Fatal("gzip target is shorter than its framing")
	}
	var buffer bytes.Buffer
	writer := gzip.NewWriter(&buffer)
	writer.Header.Extra = make([]byte, padding)
	if _, err := writer.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if buffer.Len() != length {
		t.Fatalf("gzip length = %d, want %d", buffer.Len(), length)
	}
	return buffer.Bytes()
}

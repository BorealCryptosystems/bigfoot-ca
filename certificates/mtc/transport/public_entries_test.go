// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/binary"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

func TestPublicEntryBundleMatchesBothViewsAndMerkleRoot(t *testing.T) {
	entries := [][]byte{[]byte("first"), []byte("second")}
	tree, err := merkle.NewTree(entries, 2)
	if err != nil {
		t.Fatal(err)
	}
	var bundle bytes.Buffer
	for _, entry := range entries {
		if err := binary.Write(&bundle, binary.BigEndian,
			uint16(len(entry))); err != nil {
			t.Fatal(err)
		}
		bundle.Write(entry)
	}
	pool, certificate, _, _ := testTLS(t)
	mirrorWire := append([]byte(nil), bundle.Bytes()...)
	fullWire := append([]byte(nil), bundle.Bytes()...)
	for i := 2; i < 256; i++ {
		fullWire = binary.BigEndian.AppendUint16(fullWire, 1)
		fullWire = append(fullWire, byte(i))
	}
	fallback := false
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter,
		r *http.Request,
	) {
		if r.Method != http.MethodGet ||
			r.URL.Path != "/ca/1/tile/entries/000.p/2" &&
				r.URL.Path != "/mirror/m/tile/entries/000.p/2" &&
				r.URL.Path != "/ca/1/tile/entries/000" &&
				r.URL.Path != "/mirror/m/tile/entries/000" {
			http.NotFound(w, r)
			return
		}
		if fallback && bytes.Contains([]byte(r.URL.Path), []byte(".p/2")) {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		if r.URL.Path == "/ca/1/tile/entries/000.p/2" ||
			r.URL.Path == "/ca/1/tile/entries/000" {
			w.Header().Set("Content-Encoding", "gzip")
			writer := gzip.NewWriter(w)
			if fallback {
				_, _ = writer.Write(fullWire)
			} else {
				_, _ = writer.Write(bundle.Bytes())
			}
			_ = writer.Close()
			return
		}
		if fallback {
			_, _ = w.Write(fullWire)
			return
		}
		_, _ = w.Write(mirrorWire)
	}))
	server.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{certificate},
	}
	server.StartTLS()
	defer server.Close()
	options := ClientOptions{
		Timeout: time.Second, MaxRequestBytes: 1,
		MaxResponseBytes: 1024,
	}
	ca, err := NewPublicClient(server.URL+"/ca",
		&tls.Config{RootCAs: pool}, options)
	if err != nil {
		t.Fatal(err)
	}
	mirror, err := NewPublicClient(server.URL+"/mirror",
		&tls.Config{RootCAs: pool}, options)
	if err != nil {
		t.Fatal(err)
	}
	client := DistributionClient{
		RPC: ca, MirrorRPC: mirror, MirrorLogPath: "/m",
		LogNumber: 1, MaxEntryBundleBytes: 1024,
	}
	reader := referenceHashReader{tree: tree}
	if err := verifyPublicEntryBundle(context.Background(), client,
		reader, 2, 1); err != nil {
		t.Fatalf("matching public entries: %v", err)
	}
	fallback = true
	client.MaxEntryBundleBytes = int64(len(fullWire))
	if err := verifyPublicEntryBundle(context.Background(), client,
		reader, 2, 1); err != nil {
		t.Fatalf("verified full-tile prefix fallback: %v", err)
	}
	fallback = false
	client.MaxEntryBundleBytes = 1024
	mirrorWire[3] ^= 1
	if err := verifyPublicEntryBundle(context.Background(), client,
		reader, 2, 1); err == nil {
		t.Fatal("accepted a divergent mirror entry")
	}
	mirrorWire = bundle.Bytes()
	client.MaxEntryBundleBytes = int64(bundle.Len() - 1)
	if err := verifyPublicEntryBundle(context.Background(), client,
		reader, 2, 1); err == nil {
		t.Fatal("accepted an entry bundle over the configured bound")
	}
}

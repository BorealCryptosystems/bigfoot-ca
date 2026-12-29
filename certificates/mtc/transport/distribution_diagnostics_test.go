// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"golang.org/x/mod/sumdb/tlog"
)

// These wrappers observe or fail the lifecycle of a real TLS response body.
// They do not synthesize response data or replace a PKI service.
type diagnosticResponseBody struct {
	io.ReadCloser
	reading  chan struct{}
	once     sync.Once
	closeErr error
}

func (body *diagnosticResponseBody) Read(data []byte) (int, error) {
	if body.reading != nil {
		body.once.Do(func() { close(body.reading) })
	}
	return body.ReadCloser.Read(data)
}

func (body *diagnosticResponseBody) Close() error {
	return errors.Join(body.ReadCloser.Close(), body.closeErr)
}

type diagnosticResponseTransport struct {
	base     http.RoundTripper
	reading  chan struct{}
	closeErr error
}

func (transport diagnosticResponseTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	response, err := transport.base.RoundTrip(request)
	if err == nil {
		response.Body = &diagnosticResponseBody{ReadCloser: response.Body, reading: transport.reading, closeErr: transport.closeErr}
	}
	return response, err
}

func TestDistributionReadPreservesTransportErrors(t *testing.T) {
	pool, serverCertificate, _, _ := testTLS(t)
	for _, name := range []string{"resource", "exact", "tile", "entries"} {
		for _, failure := range []string{"truncated", "cancelled", "close"} {
			t.Run(name+"/"+failure, func(t *testing.T) {
				// A static byte stream tests the HTTP reader itself. No certificate
				// validation or other business result is supplied by this endpoint.
				server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
					w.Header().Set("Content-Type", "application/octet-stream")
					w.Header().Set("Content-Length", "2")
					body := "x"
					if failure == "close" {
						body = "ok"
					}
					if _, err := io.WriteString(w, body); err != nil {
						t.Error(err)
						return
					}
					if failure == "cancelled" {
						w.(http.Flusher).Flush()
						<-request.Context().Done()
					}
				}))
				server.TLS = &tls.Config{Certificates: []tls.Certificate{serverCertificate}, MinVersion: tls.VersionTLS13}
				server.StartTLS()
				defer server.Close()
				client, err := NewPublicClient(server.URL, &tls.Config{RootCAs: pool},
					ClientOptions{Timeout: 300 * time.Second, MaxRequestBytes: 1024, MaxResponseBytes: 1024})
				if err != nil {
					t.Fatal(err)
				}
				base := client.http.Transport.(*http.Transport)
				defer base.CloseIdleConnections()
				reading := make(chan struct{})
				closeFailure := errors.New("injected response close failure")
				wrapper := diagnosticResponseTransport{base: base, reading: reading}
				if failure == "close" {
					wrapper.closeErr = closeFailure
				}
				client.http.Transport = wrapper
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				done := make(chan error, 1)
				go func() {
					var err error
					switch name {
					case "exact":
						_, err = client.readExact(ctx, 1024, "application/octet-stream")
					case "resource":
						_, err = (DistributionClient{RPC: client}).read(ctx, "/resource", 1024, "application/octet-stream")
					case "tile":
						reader := verifiedTileReader{client: DistributionClient{RPC: client, LogNumber: 1}, ctx: ctx, remaining: 1}
						_, err = reader.ReadTiles([]tlog.Tile{{H: 8, L: 0, N: 0, W: 1}})
					case "entries":
						tree, treeErr := merkle.NewTree([][]byte{[]byte("entry")}, 1)
						if treeErr != nil {
							done <- treeErr
							return
						}
						err = verifyPublicEntryBundle(ctx, DistributionClient{RPC: client, MirrorRPC: client, LogNumber: 1, MaxEntryBundleBytes: 1024}, referenceHashReader{tree: tree}, 1, 0)
					}
					done <- err
				}()
				if failure == "cancelled" {
					select {
					case <-reading:
						cancel()
					case err := <-done:
						t.Fatal("request ended before body read", err)
					case <-t.Context().Done():
						t.Fatal(t.Context().Err())
					}
				}
				err = <-done
				switch failure {
				case "truncated":
					if !errors.Is(err, io.ErrUnexpectedEOF) || !errors.Is(err, ErrRemote) {
						t.Fatal("lost truncation diagnostic", err)
					}
				case "cancelled":
					if !errors.Is(err, context.Canceled) {
						t.Fatal("lost cancellation", err)
					}
				case "close":
					if !errors.Is(err, closeFailure) {
						t.Fatal("ignored close failure", err)
					}
				}
			})
		}
	}
}

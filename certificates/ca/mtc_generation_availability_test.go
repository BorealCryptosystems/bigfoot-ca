// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/tls"
	"io"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// Exercise the real configured handler, stores, peers and TLS listeners.
// Only the response writer is paused to hold an already admitted request.
func TestMTCGenerationDistributionAvailability(t *testing.T) {
	for _, unavailable := range []bool{false, true} {
		name := "busy"
		if unavailable {
			name = "unavailable"
		}
		t.Run(name, func(t *testing.T) {
			x := newMTCFamilyConfigurationCapacity(t, "bbolt", false, 8)
			prepareMTCFamilyGeneration(t, x, "bbolt")
			x.config.MTC.Distribution.MaxConcurrent = 1
			instance, err := New(x.config, WithPassword([]byte("password")), WithLocalStoreInitialization(true),
				WithTLSConfig(&tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{x.identity}}))
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, instance.Stop()) })
			selected, _, err := instance.mtc.family.current(t.Context())
			require.NoError(t, err)
			template, spki := mtcAppendSubject(t)
			_, err = selected.Issuer.SubmitContext(t.Context(), [32]byte{1}, template, spki)
			require.NoError(t, err)
			require.NoError(t, selected.Close())
			advanced, err := instance.mtc.familyLoops.checkpoint.Step(t.Context())
			require.NoError(t, err)
			require.True(t, advanced, "the historical checkpoint must exist before testing retrieval")
			original := instance.mtcDistributionSrv.Handler
			if unavailable {
				// A nil generation is the actual boundary state used by startup
				// when lifecycle validation is unavailable. Historical reads keep
				// their real configured handler and existing stores.
				instance.mtcDistributionSrv.Handler, err = mtcGenerationDistributionHandler(original, nil, *instance.mtc.options.Distribution)
				require.NoError(t, err)
			}
			entered, release := make(chan struct{}), make(chan struct{})
			var once sync.Once
			unblock := func() { once.Do(func() { close(release) }) }
			defer unblock()
			if !unavailable {
				instance.mtcDistributionSrv.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.Header.Get("X-Test-Pause-Write") == "yes" {
						w = &mtcPausedGenerationWriter{ResponseWriter: w, entered: entered, release: release, request: r}
					}
					original.ServeHTTP(w, r)
				})
			}
			listener := x.reserved[2]
			x.reserved = append(x.reserved[:2], x.reserved[3:]...)
			done := make(chan error, 1)
			go func() { done <- instance.mtcDistributionSrv.Serve(listener) }()
			origin := x.config.MTC.Distribution.TrustUpdateOrigin
			address := origin + "/internal/mtc/trust/state"
			initialStatus, initialNote, err := mtcFamilyHTTPRead(x.reader, http.MethodGet, origin+"/1/checkpoint")
			require.NoError(t, err)
			require.Equal(t, http.StatusOK, initialStatus, string(initialNote))
			require.NotEmpty(t, initialNote)
			first := make(chan error, 1)
			if !unavailable {
				request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, address, nil)
				require.NoError(t, err)
				request.Header.Set("X-Test-Pause-Write", "yes")
				go func() {
					response, err := x.reader.Do(request)
					if err == nil {
						_, err = io.Copy(io.Discard, response.Body)
						closeErr := response.Body.Close()
						if err == nil {
							err = closeErr
						}
					}
					first <- err
				}()
				select {
				case <-entered:
				case <-time.After(300 * time.Second):
					t.Fatal("real generation response did not reach the transport pause")
				}
			}
			status, body, err := mtcFamilyHTTPRead(x.reader, http.MethodGet, address)
			require.NoError(t, err)
			require.Equal(t, http.StatusServiceUnavailable, status)
			if unavailable {
				require.Equal(t, "trust unavailable\n", string(body))
			} else {
				require.Equal(t, "busy\n", string(body))
				unblock()
				require.NoError(t, <-first)
				status, _, err = mtcFamilyHTTPRead(x.reader, http.MethodGet, address)
				require.NoError(t, err)
				require.Equal(t, http.StatusOK, status, "admission must be released")
			}
			status, retainedNote, err := mtcFamilyHTTPRead(x.reader, http.MethodGet, origin+"/1/checkpoint")
			require.NoError(t, err)
			require.Equal(t, http.StatusOK, status, "historical checkpoint remains available")
			require.Equal(t, initialNote, retainedNote)
			require.NoError(t, instance.Stop())
			require.ErrorIs(t, <-done, http.ErrServerClosed)
		})
	}
}

type mtcPausedGenerationWriter struct {
	http.ResponseWriter
	entered chan<- struct{}
	release <-chan struct{}
	request *http.Request
}

func (writer *mtcPausedGenerationWriter) Write(data []byte) (int, error) {
	close(writer.entered)
	select {
	case <-writer.release:
		return writer.ResponseWriter.Write(data)
	case <-writer.request.Context().Done():
		return 0, writer.request.Context().Err()
	}
}

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/landmark"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/stretchr/testify/require"
)

type mtcPrivateFamilyFixture struct {
	runtime *mtcFamilyRuntimeFixture
	options mtcDistributionOptions
	client  *http.Client
	foreign *http.Client
	notes   map[uint16][]byte
	states  map[uint16]checkpoint.State
}

func newMTCPrivateFamilyFixture(t *testing.T, driver string) *mtcPrivateFamilyFixture {
	t.Helper()
	x := newMTCFamilyRuntimeFixture(t, driver)
	lab, roots, reader, foreign := mtcLabFixture(t)
	identity, err := loadMTCClientIdentity(lab.ServerCert, lab.ServerKey, []byte("password"))
	require.NoError(t, err)
	f := &mtcPrivateFamilyFixture{
		runtime: x,
		notes:   make(map[uint16][]byte), states: make(map[uint16]checkpoint.State),
		options: mtcDistributionOptions{
			address: "127.0.0.1:0",
			tls: &tls.Config{
				MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert,
				ClientCAs: roots, Certificates: []tls.Certificate{identity},
			},
			readers: [][32]byte{sha256.Sum256(reader.Certificate[0])},
			limits: transport.DistributionLimits{
				MaxResponseBytes: 64 << 10, MaxConcurrent: 1, MaxActiveLandmarks: 8,
			},
			readHeaderTimeout: 300 * time.Second, readTimeout: 300 * time.Second,
			writeTimeout: 300 * time.Second, idleTimeout: 300 * time.Second,
		},
	}
	for i, identity := range []tls.Certificate{reader, foreign} {
		client := &http.Client{
			Timeout:       300 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			Transport: &http.Transport{TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS13, RootCAs: roots, Certificates: []tls.Certificate{identity},
			}},
		}
		t.Cleanup(client.CloseIdleConnections)
		if i == 0 {
			f.client = client
		} else {
			f.foreign = client
		}
	}
	public, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	spki, err := x509.MarshalPKIXPublicKey(public)
	require.NoError(t, err)
	now := time.Now().UTC().Truncate(time.Second)
	for number := uint16(1); number <= 2; number++ {
		opened, options, err := x.selector.current(t.Context())
		require.NoError(t, err)
		template := &x509.Certificate{
			NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
			DNSNames:    []string{fmt.Sprintf("log%d.example.test", number)},
			KeyUsage:    x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		request := [32]byte{byte(number)}
		_, err = opened.Issuer.SubmitContext(t.Context(), request, template, spki)
		require.NoError(t, err)
		_, err = opened.Worker.Step(t.Context())
		require.NoError(t, err)
		_, err = opened.Issuer.Complete(t.Context(), request, now)
		require.NoError(t, err)
		var found bool
		f.states[number], f.notes[number], found, err = opened.Journal.PublishedCheckpoint()
		require.True(t, found)
		require.NoError(t, err)
		require.Equal(t, uint64(1), f.states[number].Size)
		if number == 1 {
			trust := options.Runtime.Trust
			next, err := x.selector.family.Rotate(t.Context(), number, x.views,
				trust.CAPublic, trust.MirrorID, trust.MirrorPublic)
			require.NoError(t, err)
			require.Equal(t, uint16(2), next)
		}
		require.NoError(t, opened.Close())
	}
	manager, err := landmark.NewFamily(x.selector.family, ledger.FamilyLandmarkOptions{
		Cadence: time.Second, MaxLifetime: time.Hour, MaxScanEntries: 4, MaxActive: 8,
	})
	require.NoError(t, err)
	for i := range 2 {
		changed, err := manager.Step(now.Add(time.Duration(i-1) * time.Second))
		require.NoError(t, err)
		require.True(t, changed)
	}
	return f
}

func (f *mtcPrivateFamilyFixture) start(t *testing.T, options mtcDistributionOptions,
	wrap func(http.Handler) http.Handler,
) *httptest.Server {
	t.Helper()
	listener, err := newMTCFamilyDistributionServer(t.Context(), f.runtime.selector, options)
	require.NoError(t, err)
	if wrap != nil {
		listener.Handler = wrap(listener.Handler)
	}
	peer := httptest.NewUnstartedServer(listener.Handler)
	peer.Config = listener.Server
	peer.TLS = listener.TLSConfig.Clone()
	peer.StartTLS()
	t.Cleanup(peer.Close)
	return peer
}

func mtcFamilyHTTPRead(client *http.Client, method, address string) (int, []byte, error) {
	request, err := http.NewRequest(method, address, nil)
	if err != nil {
		return 0, nil, err
	}
	response, err := client.Do(request)
	if err != nil {
		return 0, nil, err
	}
	data, readErr := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	closeErr := response.Body.Close()
	if readErr != nil {
		return response.StatusCode, nil, readErr
	}
	return response.StatusCode, data, closeErr
}

func TestMTCFamilyPrivateDistribution(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			f := newMTCPrivateFamilyFixture(t, driver)
			x := f.runtime
			x.stopGuard()
			x.stopMirror()
			beforeGuard, beforeMirror := x.guardCalls.Load(), x.mirrorCalls.Load()
			name, err := certificate.Name(x.cfg.MTC.CAID)
			require.NoError(t, err)
			for restart := range 2 {
				if restart != 0 {
					x.reopen(t)
				}
				peer := f.start(t, f.options, nil)
				for number := uint16(1); number <= 2; number++ {
					prefix := fmt.Sprintf("%s/%d/", peer.URL, number)
					status, note, err := mtcFamilyHTTPRead(f.client, http.MethodGet, prefix+"checkpoint")
					require.NoError(t, err)
					require.Equal(t, http.StatusOK, status)
					require.Equal(t, f.notes[number], note)
					state, _, err := cosign.ParseCheckpointNote(note, f.states[number].Origin,
						name, x.options.Runtime.Trust.CAPublic)
					require.NoError(t, err)
					require.Equal(t, f.states[number], state)
					status, tile, err := mtcFamilyHTTPRead(f.client, http.MethodGet, prefix+"tile/0/000.p/1")
					require.NoError(t, err)
					require.Equal(t, http.StatusOK, status)
					root := f.states[number].Root
					require.Equal(t, root[:], tile)
					status, data, err := mtcFamilyHTTPRead(f.client, http.MethodGet, prefix+"tile/entries/000.p/1")
					require.NoError(t, err)
					require.Equal(t, http.StatusOK, status)
					require.NotEmpty(t, data)
					status, data, err = mtcFamilyHTTPRead(f.client, http.MethodGet, prefix+"landmarks")
					require.NoError(t, err)
					require.Equal(t, http.StatusOK, status)
					require.NotEmpty(t, data)
				}
				for _, resource := range []string{
					"/0/checkpoint", "/01/checkpoint", "/+1/checkpoint", "/65536/checkpoint",
					"/4/checkpoint", "/1/../2/checkpoint", "/%31/checkpoint",
					"/1/checkpoint?extra=1", "/1/", "/1/unknown", "/1/tile/0/000.p/2",
				} {
					status, _, err := mtcFamilyHTTPRead(f.client, http.MethodGet, peer.URL+resource)
					require.NoError(t, err)
					require.Equal(t, http.StatusNotFound, status, resource)
				}
				status, _, err := mtcFamilyHTTPRead(f.client, http.MethodGet, peer.URL+"/3/checkpoint")
				require.NoError(t, err)
				require.Equal(t, http.StatusServiceUnavailable, status, "future journal must not be created")
				status, _, err = mtcFamilyHTTPRead(f.client, http.MethodPost, peer.URL+"/1/checkpoint")
				require.NoError(t, err)
				require.Equal(t, http.StatusNotFound, status)
				status, _, err = mtcFamilyHTTPRead(f.foreign, http.MethodGet, peer.URL+"/1/checkpoint")
				require.NoError(t, err)
				require.Equal(t, http.StatusForbidden, status)
				_, current, err := x.selector.family.Current(t.Context())
				require.NoError(t, err)
				require.Equal(t, uint16(2), current)
				require.Equal(t, beforeGuard, x.guardCalls.Load())
				require.Equal(t, beforeMirror, x.mirrorCalls.Load())
				peer.Close()
			}
			limited := f.options
			limited.limits.MaxResponseBytes = 64
			peer := f.start(t, limited, nil)
			status, _, err := mtcFamilyHTTPRead(f.client, http.MethodGet, peer.URL+"/1/checkpoint")
			require.NoError(t, err)
			require.Equal(t, http.StatusServiceUnavailable, status)
		})
	}
}

// This response writer delays delivery of a real response, without replacing
// the authority, store, transport or cosigners. Admission must stay held until
// that delivery finishes, including against requests for another journal.
type mtcHeldResponse struct {
	http.ResponseWriter
	entered chan<- struct{}
	release <-chan struct{}
}

func (w mtcHeldResponse) Write(data []byte) (int, error) {
	w.entered <- struct{}{}
	<-w.release
	return w.ResponseWriter.Write(data)
}

func TestMTCFamilyDistributionAdmission(t *testing.T) {
	f := newMTCPrivateFamilyFixture(t, "bbolt")
	entered, release := make(chan struct{}, 1), make(chan struct{})
	var once sync.Once
	releaseResponse := func() { once.Do(func() { close(release) }) }
	t.Cleanup(releaseResponse)
	peer := f.start(t, f.options, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/1/checkpoint" {
				w = mtcHeldResponse{ResponseWriter: w, entered: entered, release: release}
			}
			next.ServeHTTP(w, r)
		})
	})
	// Release before httptest shutdown even if an assertion aborts the test.
	t.Cleanup(releaseResponse)
	type result struct {
		status int
		err    error
	}
	done := make(chan result, 1)
	go func() {
		status, _, err := mtcFamilyHTTPRead(f.client, http.MethodGet, peer.URL+"/1/checkpoint")
		done <- result{status: status, err: err}
	}()
	select {
	case <-entered:
	case result := <-done:
		t.Fatalf("first request did not enter response delivery: %+v", result)
	case <-t.Context().Done():
		t.Fatal(t.Context().Err())
	}
	status, _, err := mtcFamilyHTTPRead(f.client, http.MethodGet, peer.URL+"/2/checkpoint")
	require.NoError(t, err)
	require.Equal(t, http.StatusServiceUnavailable, status, "the limit must be shared across journals")
	releaseResponse()
	received := <-done
	require.NoError(t, received.err)
	require.Equal(t, http.StatusOK, received.status)
	status, _, err = mtcFamilyHTTPRead(f.client, http.MethodGet, peer.URL+"/2/checkpoint")
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, status)
}

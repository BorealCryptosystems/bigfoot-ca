// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/landmark"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ldp"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/stretchr/testify/require"
)

func mtcFamilyPublicOptions(t *testing.T) (mtcPublicDistributionOptions, *http.Client) {
	t.Helper()
	lab, roots, _, _ := mtcLabFixture(t)
	identity, err := loadMTCClientIdentity(lab.ServerCert, lab.ServerKey, []byte("password"))
	require.NoError(t, err)
	options := mtcPublicDistributionOptions{
		address:    "127.0.0.1:0",
		prefixPath: "/proofs",
		crlPath:    "/crl",
		tls: &tls.Config{MinVersion: tls.VersionTLS13,
			Certificates: []tls.Certificate{identity}},
		limits: transport.DistributionLimits{MaxResponseBytes: 64 << 10,
			MaxConcurrent:      1,
			MaxActiveLandmarks: 8},
		checkpointAge:     time.Hour,
		promotionInterval: time.Second,
		readHeaderTimeout: 300 * time.Second,
		readTimeout:       300 * time.Second,
		writeTimeout:      300 * time.Second,
		idleTimeout:       300 * time.Second,
	}
	client := &http.Client{
		Timeout:       300 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13,
			RootCAs: roots}},
	}
	t.Cleanup(client.CloseIdleConnections)
	return options, client
}

func startMTCFamilyPublic(t *testing.T, x *mtcFamilyRuntimeFixture, auth *authority.Authority,
	options mtcPublicDistributionOptions,
) (*httptest.Server, *transport.PublicFamilyDistribution) {
	t.Helper()
	return startMTCFamilyPublicWrapped(t, x, auth, options, nil)
}

func startMTCFamilyPublicWrapped(t *testing.T, x *mtcFamilyRuntimeFixture, auth *authority.Authority,
	options mtcPublicDistributionOptions, wrap func(http.Handler) http.Handler,
) (*httptest.Server, *transport.PublicFamilyDistribution) {
	t.Helper()
	listener, public, err := newMTCFamilyPublicDistributionServer(t.Context(), x.selector, options, auth)
	require.NoError(t, err)
	if wrap != nil {
		listener.Handler = wrap(listener.Handler)
	}
	peer := httptest.NewUnstartedServer(listener.Handler)
	peer.Config, peer.TLS = listener.Server, listener.TLSConfig.Clone()
	peer.StartTLS()
	t.Cleanup(peer.Close)
	return peer, public
}

func TestMTCFamilyPublicDistribution(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			x := newMTCFamilyACMEFixtureConfigured(t, driver, true)
			options, client := mtcFamilyPublicOptions(t)
			peer, public := startMTCFamilyPublic(t, x.runtime, x.auth, options)
			x.runtime.selector.ldpPrefix = peer.URL + options.prefixPath
			status, _, err := mtcFamilyHTTPRead(client, http.MethodGet, peer.URL+"/proofs/1/checkpoint")
			require.NoError(t, err)
			require.Equal(t, http.StatusServiceUnavailable, status)
			var first []byte
			for number := uint16(1); number <= 2; number++ {
				order := x.readyOrder(t)
				wire, err := x.client.FetchMTCOrderContext(t.Context(), x.baseURL+"/order/"+order.ID, 65536)
				require.NoError(t, err)
				require.NoError(t, x.client.FinalizeMTCOrderContext(t.Context(), wire.FinalizeURL, x.csr))
				pending, err := x.store.GetOrder(t.Context(), order.ID)
				require.NoError(t, err)
				opened, selected, err := x.runtime.selector.forOrigin(t.Context(), pending.MTC.Origin)
				require.NoError(t, err)
				_, err = opened.Worker.Step(t.Context())
				require.NoError(t, err)
				completion, err := acme.NewMTCCompletionService(x.store, x.auth, opened.Issuer, 2)
				require.NoError(t, err)
				count, err := completion.Step(t.Context())
				require.NoError(t, err)
				require.Equal(t, 1, count)
				valid, err := x.store.GetOrder(t.Context(), order.ID)
				require.NoError(t, err)
				cert, err := x.store.GetCertificate(t.Context(), valid.CertificateID)
				require.NoError(t, err)
				uris, err := ldp.ParseExtension(cert.Leaf, x.runtime.selector.ldp.ExperimentalOID, 1, 512)
				require.NoError(t, err)
				require.Equal(t, []string{fmt.Sprintf("%s/proofs/%d/ldp", peer.URL, number)}, uris)
				if number == 1 {
					first = cert.Leaf.Raw
					trust := selected.Runtime.Trust
					_, err = x.runtime.selector.family.Rotate(t.Context(), number, x.runtime.views,
						trust.CAPublic, trust.MirrorID, trust.MirrorPublic)
					require.NoError(t, err)
				}
				require.NoError(t, opened.Close())
			}
			manager, err := landmark.NewFamily(x.runtime.selector.family, ledger.FamilyLandmarkOptions{
				Cadence:        time.Second,
				MaxLifetime:    time.Hour,
				MaxScanEntries: 4,
				MaxActive:      8,
			})
			require.NoError(t, err)
			now := time.Now().UTC().Truncate(time.Second)
			for i := range 2 {
				changed, err := manager.Step(now.Add(time.Duration(i-1) * time.Second))
				require.NoError(t, err)
				require.True(t, changed)
			}
			require.NoError(t, x.client.RevokeMTCCertificateContext(t.Context(), first, nil))
			crl, err := x.runtime.owner.ReadMTCCRLForGeneration()
			require.NoError(t, err)
			x.runtime.stopGuard()
			x.runtime.stopMirror()
			guardCalls, mirrorCalls := x.runtime.guardCalls.Load(), x.runtime.mirrorCalls.Load()
			require.NoError(t, public.Promote(t.Context()), "fresh original notes need no cosigner")
			through, err := x.runtime.selector.family.PublicPromotionThrough(t.Context())
			require.NoError(t, err)
			require.Equal(t, uint16(1), through)
			var saved [][]byte
			for reload := range 2 {
				if reload != 0 {
					peer.Close()
					peer, public = startMTCFamilyPublic(t, x.runtime, x.auth, options)
					// A new listener reads durable state with no promotion call.
				}
				for number := uint16(1); number <= 2; number++ {
					opened, selected, err := x.runtime.selector.forNumber(t.Context(), number)
					require.NoError(t, err)
					state, note, found, err := opened.Journal.PublishedCheckpoint()
					require.NoError(t, err)
					require.True(t, found)
					prefix := fmt.Sprintf("%s/proofs/%d/", peer.URL, number)
					status, data, err := mtcFamilyHTTPRead(client, http.MethodGet, prefix+"checkpoint")
					require.NoError(t, err)
					require.Equal(t, http.StatusOK, status)
					require.Equal(t, note, data)
					status, data, err = mtcFamilyHTTPRead(client, http.MethodGet, prefix+"tile/0/000.p/1")
					require.NoError(t, err)
					require.Equal(t, http.StatusOK, status)
					require.Equal(t, state.Root[:], data)
					status, data, err = mtcFamilyHTTPRead(client, http.MethodGet, prefix+"ldp?st=0&ed=1")
					require.NoError(t, err)
					require.Equal(t, http.StatusOK, status)
					proof, err := ldp.ParseResponse(data, ldp.Limits{
						MaxResponseBytes:   64 << 10,
						MaxLandmarkBytes:   64 << 10,
						MaxCheckpointBytes: 64 << 10,
						MaxProofs:          1,
						MaxHashesPerProof:  96,
						MaxSignatures:      2,
					})
					require.NoError(t, err)
					require.NoError(t, ldp.VerifyChain(proof, merkle.Interval{Start: 0,
						End: 1}, state.Root))
					require.Len(t, proof.Checkpoint.Signatures, 2)
					status, v3, err := mtcFamilyHTTPRead(client, http.MethodGet, prefix+"ldp?v=3&st=0&ed=1")
					require.NoError(t, err)
					require.Equal(t, http.StatusOK, status)
					verifyPublishedV3(t, client, prefix, v3)
					for _, sig := range proof.Checkpoint.Signatures {
						name, err := certificate.Name(sig.ID)
						require.NoError(t, err)
						key := selected.Runtime.Trust.CAPublic
						if string(sig.ID) == string(selected.Runtime.Trust.MirrorID) {
							key = selected.Runtime.Trust.MirrorPublic
						} else {
							require.Equal(t, selected.Runtime.Trust.CAID, sig.ID)
						}
						require.NoError(t, cosign.Verify(key, cosign.Signature{
							Name:      name,
							Timestamp: sig.Timestamp,
							Bytes:     sig.Signature,
						}, state.Origin, 0, state.Size, state.Root))
					}
					record, _, err := opened.Journal.(*ledger.NoSQLJournal).LocalPublicRecord(t.Context())
					require.NoError(t, err)
					if reload == 0 {
						saved = append(saved, record.Note)
					} else {
						require.Equal(t, saved[number-1], record.Note)
					}
					require.NoError(t, opened.Close())
				}
				status, data, err := mtcFamilyHTTPRead(client, http.MethodGet, peer.URL+"/crl")
				require.NoError(t, err)
				require.Equal(t, http.StatusOK, status)
				require.Equal(t, crl.DER, data)
				list, err := x509.ParseRevocationList(data)
				require.NoError(t, err)
				ca, err := x509.ParseCertificate(x.runtime.selector.base.CACertificateDER)
				require.NoError(t, err)
				require.NoError(t, list.CheckSignatureFrom(ca))
				require.Len(t, list.RevokedCertificateEntries, 1)
				require.Equal(t, uint64(1)<<48, list.RevokedCertificateEntries[0].SerialNumber.Uint64())
			}
			for _, resource := range []string{
				"/proofs/0/checkpoint", "/proofs/01/checkpoint", "/proofs/+1/checkpoint", "/proofs/65536/checkpoint",
				"/proofs/%31/checkpoint", "/proofs/1/../2/checkpoint", "/proofs/1/checkpoint?q=1", "/proofs/1/unknown",
			} {
				status, _, err := mtcFamilyHTTPRead(client, http.MethodGet, peer.URL+resource)
				require.NoError(t, err)
				require.Equal(t, http.StatusNotFound, status, resource)
			}
			status, _, err = mtcFamilyHTTPRead(client, http.MethodGet, peer.URL+"/proofs/3/checkpoint")
			require.NoError(t, err)
			require.Equal(t, http.StatusServiceUnavailable, status)
			status, _, err = mtcFamilyHTTPRead(client, http.MethodGet, peer.URL+"/proofs/1/ldp?st=0&ed=2")
			require.NoError(t, err)
			require.Equal(t, http.StatusServiceUnavailable, status)
			status, _, err = mtcFamilyHTTPRead(client, http.MethodGet, peer.URL+"/proofs/1/ldp?bad=1")
			require.NoError(t, err)
			require.Equal(t, http.StatusBadRequest, status)
			// Freshness follows signed times even when a listener is rebuilt.
			stale := options
			stale.checkpointAge = time.Nanosecond
			stalePeer, _ := startMTCFamilyPublic(t, x.runtime, x.auth, stale)
			for _, resource := range []string{"checkpoint", "ldp?st=0&ed=1", "landmarks"} {
				status, _, err := mtcFamilyHTTPRead(client, http.MethodGet, stalePeer.URL+"/proofs/1/"+resource)
				require.NoError(t, err)
				require.Equal(t, http.StatusServiceUnavailable, status)
			}
			status, _, err = mtcFamilyHTTPRead(client, http.MethodGet, stalePeer.URL+"/proofs/1/tile/0/000.p/1")
			require.NoError(t, err)
			require.Equal(t, http.StatusOK, status)
			require.Equal(t, guardCalls, x.runtime.guardCalls.Load())
			require.Equal(t, mirrorCalls, x.runtime.mirrorCalls.Load(), "GET and reconstruction must not refresh")
			require.NoError(t, public.Promote(t.Context()))
			if driver == "bbolt" {
				t.Run("shared_http_admission", func(t *testing.T) {
					exerciseMTCFamilyPublicAdmission(t, x, options, client)
				})
			}
		})
	}
}

func TestMTCFamilyPublicBoundedProgress(t *testing.T) {
	x := newMTCFamilyRuntimeFixtureCapacity(t, "bbolt", 3)
	cfg := mtcCATestConfig(t, t.TempDir())
	cfg.MTC, cfg.DB, cfg.AuthorityConfig = x.cfg.MTC, x.cfg.DB, x.cfg.AuthorityConfig
	cfg.MTC.Public, cfg.MTC.LDP, cfg.CRL = nil, nil, nil
	auth, err := authority.New(cfg, authority.WithDatabase(x.owner), authority.WithMTCRole())
	require.NoError(t, err)
	t.Cleanup(auth.CloseForReload)
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	spki, err := x509.MarshalPKIXPublicKey(publicKey)
	require.NoError(t, err)
	opened, _, err := x.selector.current(t.Context())
	require.NoError(t, err)
	now := time.Now().UTC().Truncate(time.Second)
	for i := byte(1); i <= 3; i++ {
		_, err = opened.Issuer.SubmitContext(t.Context(), [32]byte{i}, &x509.Certificate{
			NotBefore:   now.Add(-time.Minute),
			NotAfter:    now.Add(time.Hour),
			DNSNames:    []string{"example.test"},
			KeyUsage:    x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}, spki)
		require.NoError(t, err)
		_, err = opened.Worker.Step(t.Context())
		require.NoError(t, err)
	}
	options, client := mtcFamilyPublicOptions(t)
	peer, public := startMTCFamilyPublic(t, x, auth, options)
	for want := uint64(1); want <= 3; want++ {
		require.NoError(t, public.Promote(t.Context()))
		record, _, err := opened.Journal.(*ledger.NoSQLJournal).LocalPublicRecord(t.Context())
		require.NoError(t, err)
		require.Equal(t, want, record.CheckedSize, "one entry per selected log and pass")
		status, _, err := mtcFamilyHTTPRead(client, http.MethodGet, peer.URL+"/proofs/1/checkpoint")
		require.NoError(t, err)
		if want < 3 {
			require.Empty(t, record.Note)
			require.Equal(t, http.StatusServiceUnavailable, status)
			peer.Close()
			peer, public = startMTCFamilyPublic(t, x, auth, options)
		} else {
			require.Equal(t, http.StatusOK, status)
		}
	}
	before, _, err := opened.Journal.(*ledger.NoSQLJournal).LocalPublicRecord(t.Context())
	require.NoError(t, err)
	caName, err := certificate.Name(x.options.Runtime.Trust.CAID)
	require.NoError(t, err)
	state, signature, err := cosign.ParseCheckpointNote(before.Note, opened.Issuer.Origin(), caName, x.options.Runtime.Trust.CAPublic)
	require.NoError(t, err)
	options.checkpointAge = 4 * time.Second
	peer.Close()
	peer, public = startMTCFamilyPublic(t, x, auth, options)
	// Exercise the actual age threshold. This integration wait is at most
	// three seconds from the original signature, not an assumed runtime SLA.
	due := time.Unix(int64(signature.Timestamp), 0).Add(3 * time.Second)
	if remaining := time.Until(due); remaining > 0 {
		timer := time.NewTimer(remaining)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-t.Context().Done():
			t.Fatal(t.Context().Err())
		}
	}
	calls := x.mirrorCalls.Load()
	require.NoError(t, public.Promote(t.Context()))
	require.Greater(t, x.mirrorCalls.Load(), calls, "refresh must use the real configured mirror")
	refreshed, _, err := opened.Journal.(*ledger.NoSQLJournal).LocalPublicRecord(t.Context())
	require.NoError(t, err)
	require.NotEqual(t, before.Note, refreshed.Note)
	refreshedState, newSignature, err := cosign.ParseCheckpointNote(refreshed.Note, state.Origin, caName, x.options.Runtime.Trust.CAPublic)
	require.NoError(t, err)
	require.Equal(t, state, refreshedState)
	require.Greater(t, newSignature.Timestamp, signature.Timestamp)
	_, original, found, err := opened.Journal.PublishedCheckpoint()
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, before.Note, original, "refresh must not rewrite the original publication")
	peer.Close()
	options.checkpointAge = time.Hour
	peer, public = startMTCFamilyPublic(t, x, auth, options)
	calls = x.mirrorCalls.Load()
	status, data, err := mtcFamilyHTTPRead(client, http.MethodGet, peer.URL+"/proofs/1/checkpoint")
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, refreshed.Note, data)
	require.Equal(t, calls, x.mirrorCalls.Load(), "restoring publication must not refresh")
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	require.ErrorIs(t, public.Promote(canceled), context.Canceled)
	record, token, err := opened.Journal.(*ledger.NoSQLJournal).LocalPublicRecord(t.Context())
	require.NoError(t, err)
	bad := record
	bad.Note = append([]byte(nil), record.Note...)
	bad.Note[len(bad.Note)-3] ^= 1
	require.NoError(t, opened.Journal.(*ledger.NoSQLJournal).StoreLocalPublicRecord(t.Context(), token, bad))
	status, _, err = mtcFamilyHTTPRead(client, http.MethodGet, peer.URL+"/proofs/1/checkpoint")
	require.NoError(t, err)
	require.Equal(t, http.StatusServiceUnavailable, status, "invalid persisted signature must not be trusted")
	require.Error(t, public.Promote(t.Context()), "corrupt publication must not be silently replaced")
}

func exerciseMTCFamilyPublicAdmission(t *testing.T, x *mtcFamilyACMEFixture,
	options mtcPublicDistributionOptions, client *http.Client,
) {
	t.Helper()
	entered, release := make(chan struct{}, 1), make(chan struct{})
	var once sync.Once
	finish := func() { once.Do(func() { close(release) }) }
	peer, _ := startMTCFamilyPublicWrapped(t, x.runtime, x.auth, options, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/proofs/1/checkpoint" {
				w = mtcHeldResponse{ResponseWriter: w,
					entered: entered,
					release: release}
			}
			next.ServeHTTP(w, r)
		})
	})
	t.Cleanup(finish)
	type outcome struct {
		status int
		err    error
	}
	done := make(chan outcome, 1)
	go func() {
		status, _, err := mtcFamilyHTTPRead(client, http.MethodGet, peer.URL+"/proofs/1/checkpoint")
		done <- outcome{status: status,
			err: err}
	}()
	select {
	case <-entered:
	case result := <-done:
		t.Fatalf("response was not held: %+v", result)
	case <-t.Context().Done():
		t.Fatal(t.Context().Err())
	}
	status, _, err := mtcFamilyHTTPRead(client, http.MethodGet, peer.URL+"/crl")
	require.NoError(t, err)
	require.Equal(t, http.StatusServiceUnavailable, status, "CRL must share the listener admission budget")
	status, _, err = mtcFamilyHTTPRead(client, http.MethodGet, peer.URL+"/proofs/1/ldp?v=3&st=0&ed=1")
	require.NoError(t, err)
	require.Equal(t, http.StatusServiceUnavailable, status, "v3 must share the listener admission budget")
	finish()
	result := <-done
	require.NoError(t, result.err)
	require.Equal(t, http.StatusOK, result.status)
	status, _, err = mtcFamilyHTTPRead(client, http.MethodGet, peer.URL+"/proofs/1/ldp?v=3&st=0&ed=1")
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, status)
	status, _, err = mtcFamilyHTTPRead(client, http.MethodGet, peer.URL+"/crl")
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, status)
}

func verifyPublishedV3(t *testing.T, client *http.Client, prefix string, body []byte) {
	t.Helper()
	reply, err := ldp.ParseResponseV3(body, ldp.Limits{MaxResponseBytes: 64 << 10, MaxLandmarkBytes: 64 << 10, MaxCheckpointBytes: 64 << 10, MaxProofs: 3, MaxHashesPerProof: 96, MaxSignatures: 2})
	require.NoError(t, err)
	require.NoError(t, reply.Window.VerifyTarget(reply.Checkpoint.Size, reply.Checkpoint.Root))
	require.NotZero(t, reply.Snapshot)
	path := fmt.Sprintf("%scontinuity/v3/%x/window", prefix, reply.Snapshot)
	status, data, err := mtcFamilyHTTPRead(client, http.MethodGet, path)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, status)
	object, err := ldp.ParseObjectV3(ldp.ObjectRequest{Snapshot: reply.Snapshot, Kind: "window"}, data)
	require.NoError(t, err)
	require.NoError(t, object.Partition.VerifyTarget(reply.Checkpoint.Size, reply.Checkpoint.Root))
	for _, invalid := range []string{path + "?hs=1", path + "/../window", prefix + "ldp?v=2&st=0&ed=1", prefix + "ldp?v=3&st=0&ed=1&hs=1"} {
		status, _, err = mtcFamilyHTTPRead(client, http.MethodGet, invalid)
		require.NoError(t, err)
		require.True(t, status == http.StatusBadRequest || status == http.StatusNotFound, "%d", status)
	}
	for _, header := range []string{"If-None-Match", "Range", "Referer", "Cookie"} {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, path, nil)
		require.NoError(t, err)
		req.Header.Set(header, "unexpected")
		resp, err := client.Do(req)
		require.NoError(t, err)
		require.NoError(t, resp.Body.Close())
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, header)
	}
}

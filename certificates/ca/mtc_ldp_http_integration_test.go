// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ldp"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/worker"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

// The calling integration test has a real published journal, guard, mirror,
// checkpoint view and landmark. HTTPS uses its existing test CA identity.
func exerciseRealMTCLDP(t *testing.T, ca *CA, tlsRoot *x509.Certificate,
	serverIdentity tls.Certificate,
) {
	t.Helper()
	if ca == nil || ca.mtc == nil || ca.mtc.runtime == nil {
		t.Fatal("MTC runtime is unavailable")
	}
	configured := ca.mtc.options.Runtime
	mirror, ok := configured.Mirror.(transport.MirrorClient)
	if !ok {
		t.Fatal("configured mirror has no authenticated transport client")
	}
	public, err := transport.NewPublicDistribution(
		transport.PrivateDistribution{
			Journal:      ca.mtc.runtime.Journal,
			View:         ca.mtc.runtime.View,
			Mirror:       mirror,
			CAID:         configured.Trust.CAID,
			MirrorID:     configured.Trust.MirrorID,
			LogNumber:    configured.Trust.LogNumber,
			CAPublic:     configured.Trust.CAPublic,
			MirrorPublic: configured.Trust.MirrorPublic,
			Limits: transport.DistributionLimits{
				MaxResponseBytes:   64 << 10,
				MaxConcurrent:      2,
				MaxActiveLandmarks: 8,
			},
		}, time.Hour, "")
	if err != nil {
		t.Fatal(err)
	}
	public.LDPEnabled = true
	public.LDPCheckpointInterval = 24 * time.Hour
	var promoteErr error
	if public.Source.Journal.FencedCheckpointsReady() {
		public.MaxCheckpointAge = 4 * time.Second
		store, ok := ca.auth.GetDatabase().(*db.DB)
		if !ok {
			t.Fatal("SQL MTC authority store is unavailable")
		}
		public.Source.ConfirmedCheckpoint = func() (checkpoint.State, bool, error) {
			record, found, err := store.ReadMTCSQLConfirmedCheckpoint(
				authorityRoleTable)
			if err != nil || !found {
				return checkpoint.State{}, found, err
			}
			return checkpoint.State{
				Origin: record.Origin, Size: record.Size, Root: record.Root,
			}, true, nil
		}
		promoteErr = promoteMTCSQLPublic(context.Background(), store, public, ca.mtc.runtime.Worker)
	} else {
		promoteErr = public.Promote(context.Background())
	}
	if err := promoteErr; err != nil {
		t.Fatalf("promote real MTC checkpoint for LDP: %v", err)
	}
	if !t.Run("v3 single-log saturation and recovery", func(t *testing.T) {
		exerciseSingleLDPAdmission(t, public.Handler())
	}) {
		t.FailNow()
	}
	server := httptest.NewUnstartedServer(public.Handler())
	server.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{serverIdentity},
	}
	server.StartTLS()
	t.Cleanup(server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(tlsRoot)
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS13,
			RootCAs:    roots,
		}},
	}
	t.Cleanup(client.CloseIdleConnections)
	response, err := client.Get(server.URL + "/1/ldp?st=0&ed=1")
	if err != nil {
		t.Fatal(err)
	}
	encoded, readErr := io.ReadAll(io.LimitReader(response.Body, 64<<10+1))
	closeErr := response.Body.Close()
	if readErr != nil || closeErr != nil || len(encoded) > 64<<10 ||
		response.StatusCode != http.StatusOK ||
		response.Header.Get("Content-Type") != "application/octet-stream" {
		t.Fatalf("real HTTPS LDP response: status=%d, size=%d, read=%v, close=%v",
			response.StatusCode, len(encoded), readErr, closeErr)
	}
	parsed, err := ldp.ParseResponse(encoded, ldp.Limits{
		MaxResponseBytes:   64 << 10,
		MaxLandmarkBytes:   64 << 10,
		MaxCheckpointBytes: 64 << 10,
		MaxProofs:          1,
		MaxHashesPerProof:  96,
		MaxSignatures:      2,
	})
	if err != nil || len(parsed.Checkpoint.Signatures) != 2 ||
		len(parsed.Landmarks) == 0 {
		t.Fatalf("real LDP response is incomplete: %v", err)
	}
	interval := merkle.Interval{Start: 0, End: 1}
	root, err := ca.mtc.runtime.Journal.RangeHash(0, 1)
	if err != nil {
		t.Fatalf("read real LDP source root: %v", err)
	}
	if err := ldp.VerifyChain(parsed, interval, root); err != nil {
		t.Fatalf("real LDP chain is invalid: %v", err)
	}
	checkV3 := func() []byte {
		t.Helper()
		status, data, err := mtcFamilyHTTPRead(client, http.MethodGet, server.URL+"/1/ldp?v=3&st=0&ed=1")
		if err != nil || status != http.StatusOK {
			t.Fatalf("v3 unavailable: %d %v", status, err)
		}
		verifyPublishedV3(t, client, server.URL+"/1/", data)
		return data
	}
	initial := checkV3()
	if public.Source.Journal.FencedCheckpointsReady() {
		exerciseSQLCheckpointRefresh(t, ca.auth.GetDatabase().(*db.DB), public, ca.mtc.runtime.Worker,
			client, server.URL+"/1/ldp?st=0&ed=1", parsed)
		if bytes.Equal(initial, checkV3()) {
			t.Fatal("idle SQL refresh did not replace the v3 envelope")
		}
	}
	for _, query := range []string{
		"st=0&st=0&ed=1", "st=00&ed=1", "st=1&ed=0",
		"st=0&ed=1&other=1",
	} {
		response, err := client.Get(server.URL + "/1/ldp?" + query)
		if err != nil {
			t.Fatalf("invalid LDP query %q could not reach HTTPS server: %v", query, err)
		}
		if err := response.Body.Close(); err != nil {
			t.Fatal(err)
		}
		if response.StatusCode != http.StatusBadRequest {
			t.Fatalf("invalid LDP query %q returned %d", query,
				response.StatusCode)
		}
	}
}

func exerciseSQLCheckpointRefresh(t *testing.T, store *db.DB, public *transport.PublicDistribution,
	owner *worker.Worker, client *http.Client, endpoint string, original ldp.Response,
) {
	t.Helper()
	before, found, err := store.ReadMTCSQLConfirmedCheckpoint(authorityRoleTable)
	if err != nil || !found {
		t.Fatalf("missing original SQL confirmation: %v", err)
	}
	base, found, err := public.Source.Journal.PublicSnapshot()
	if err != nil || !found {
		t.Fatalf("missing original publication: %v", err)
	}
	claimer, err := store.NewMTCSQLEffectClaimer(authorityRoleTable)
	if err != nil {
		t.Fatal(err)
	}
	bad := effect.PublicRefresh{
		Proof:  base.Proof,
		Period: time.Now().Unix(),
	}
	bad.Proof.MirrorSignatureDigest[0] ^= 1
	claim, err := bad.Claim(claimer.Generation(), effect.PublicCARefreshKind)
	if err != nil {
		t.Fatal(err)
	}
	if err := claimer.(effect.RefreshClaimer).ClaimRefresh(bad, claim); err == nil {
		t.Fatal("SQL authorized a refresh on a different confirmation")
	}
	// Wait for the configured freshness deadline of the promoted snapshot.
	// A GET must not manufacture a new signature to make this request succeed.
	time.Sleep(time.Until(base.PromotedAt.Add(public.MaxCheckpointAge)))
	response, err := client.Get(endpoint)
	if err != nil {
		t.Fatal(err)
	}
	if err := response.Body.Close(); err != nil || response.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expired public snapshot returned %d: %v", response.StatusCode, err)
	}
	if err := promoteMTCSQLPublic(context.Background(), store, public, owner); err != nil {
		t.Fatalf("refresh confirmed SQL checkpoint: %v", err)
	}
	response, err = client.Get(endpoint)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := io.ReadAll(io.LimitReader(response.Body, 64<<10+1))
	if closeErr := response.Body.Close(); err != nil || closeErr != nil || response.StatusCode != http.StatusOK {
		t.Fatalf("refreshed public checkpoint returned %d: %v, %v", response.StatusCode, err, closeErr)
	}
	fresh, err := ldp.ParseResponse(wire, ldp.Limits{
		MaxResponseBytes:   64 << 10,
		MaxLandmarkBytes:   64 << 10,
		MaxCheckpointBytes: 64 << 10,
		MaxProofs:          1,
		MaxHashesPerProof:  96,
		MaxSignatures:      2,
	})
	if err != nil || fresh.Checkpoint.Size != original.Checkpoint.Size ||
		fresh.Checkpoint.Root != original.Checkpoint.Root ||
		len(fresh.Checkpoint.Signatures) != len(original.Checkpoint.Signatures) ||
		ldp.VerifyChain(fresh, original.Proofs[0].Source, original.Proofs[0].SourceRoot) != nil {
		t.Fatalf("refresh changed the confirmed tree or proof: %v", err)
	}
	for i, sig := range fresh.Checkpoint.Signatures {
		old := original.Checkpoint.Signatures[i]
		if !bytes.Equal(sig.ID, old.ID) || sig.Timestamp <= old.Timestamp || bytes.Equal(sig.Signature, old.Signature) {
			t.Fatal("checkpoint did not refresh each cosignature")
		}
	}
	after, found, err := store.ReadMTCSQLConfirmedCheckpoint(authorityRoleTable)
	if err != nil || !found || after != before {
		t.Fatalf("refresh changed the confirmed issuance checkpoint: %v", err)
	}
	stored, found, err := public.Source.Journal.PublicSnapshot()
	if err != nil || !found || stored.Claim != base.Claim || !bytes.Equal(stored.Note, base.Note) {
		t.Fatalf("refresh replaced the original publication receipt: %v", err)
	}
	t.Log("SQL idle checkpoint refreshed after expiry with two new signatures and unchanged issuance")
}

func exerciseSingleLDPAdmission(t *testing.T, handler http.Handler) {
	t.Helper()
	makeRequest := func() *http.Request {
		return httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/1/ldp?v=3&st=0&ed=1", nil)
	}
	entered := make(chan struct{}, 2)
	release := make(chan struct{})
	done := make(chan int, 2)
	for range 2 {
		go func() {
			w := httptest.NewRecorder()
			handler.ServeHTTP(mtcHeldResponse{ResponseWriter: w, entered: entered, release: release}, makeRequest())
			done <- w.Code
		}()
		select {
		case <-entered:
		case <-t.Context().Done():
			close(release)
			t.Fatal(t.Context().Err())
		case status := <-done:
			close(release)
			t.Fatalf("admitted response not held (status %d)", status)
		}
	}
	full := httptest.NewRecorder()
	handler.ServeHTTP(full, makeRequest())
	close(release)
	for range 2 {
		if status := <-done; status != http.StatusOK {
			t.Fatalf("held v3 status %d", status)
		}
	}
	next := httptest.NewRecorder()
	handler.ServeHTTP(next, makeRequest())
	if full.Code != http.StatusServiceUnavailable || next.Code != http.StatusOK {
		t.Fatalf("v3 saturation=%d, released=%d", full.Code, next.Code)
	}
}

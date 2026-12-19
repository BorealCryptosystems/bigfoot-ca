// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ldp"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

// The calling integration test has a real published journal, guard, mirror,
// checkpoint view and landmark. The handler is exercised without a test server.
func exerciseRealMTCLDP(t *testing.T, ca *CA) {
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
	if err := public.Promote(context.Background()); err != nil {
		t.Fatalf("promote real MTC checkpoint for LDP: %v", err)
	}
	handler := public.Handler()
	request := httptest.NewRequest(http.MethodGet,
		"https://ca.example.test/1/ldp?st=0&ed=1", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK ||
		response.Header().Get("Content-Type") != "application/octet-stream" {
		t.Fatalf("real LDP response: %d, %s", response.Code,
			response.Body.String())
	}
	parsed, err := ldp.ParseResponse(response.Body.Bytes(), ldp.Limits{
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
	for _, query := range []string{
		"st=0&st=0&ed=1", "st=00&ed=1", "st=1&ed=0",
		"st=0&ed=1&other=1",
	} {
		request := httptest.NewRequest(http.MethodGet,
			"https://ca.example.test/1/ldp?"+query, nil)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusBadRequest {
			t.Fatalf("invalid LDP query %q returned %d", query,
				response.Code)
		}
	}
}

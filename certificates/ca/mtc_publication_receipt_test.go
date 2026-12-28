// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package ca

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
)

func TestMTCPublicationReceiptSurvivesAdvancedSigningViews(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			runConfiguredMTCServiceCase(t, nil, func(cfg *config.Config) {
				cfg.DB.Type = driver
				cfg.MTC.ViewStore.Type = driver
				cfg.MTC.Lifecycle.StateStore.Type = driver
				cfg.MTC.Lifecycle.AnchorStore.Type = driver
			}, exerciseMTCPublicationReceipt)
		})
	}
}

func exerciseMTCPublicationReceipt(t *testing.T, ca *CA, err error,
	_ *config.Config, _ mtcOptions, _ []net.Listener,
) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	runtime := ca.mtc.runtime
	options := ca.mtc.options.Runtime
	request := idleSubmit(t, ca, 1)
	if advanced, err := runtime.Worker.Step(ctx); err != nil || !advanced {
		t.Fatalf("initial publication: advanced=%t err=%v", advanced, err)
	}
	if advanced, err := runtime.Landmark.Step(time.Now()); err != nil || !advanced {
		t.Fatalf("initial landmark: advanced=%t err=%v", advanced, err)
	}
	original, err := runtime.Issuer.Complete(ctx, request, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	first, note, found, err := runtime.Journal.PublishedCheckpoint()
	if err != nil || !found || first.Size != 1 {
		t.Fatalf("publication receipt: found=%t err=%v", found, err)
	}
	caName, err := certificate.Name(options.Trust.CAID)
	if err != nil {
		t.Fatal(err)
	}
	mirrorName, err := certificate.Name(options.Trust.MirrorID)
	if err != nil {
		t.Fatal(err)
	}
	caState, caSignature, err := cosign.ParseCheckpointNote(note, first.Origin, caName, options.Trust.CAPublic)
	if err != nil || caState != first {
		t.Fatal("CA signature in receipt", err)
	}
	mirrorState, mirrorSignature, err := cosign.ParseCheckpointNote(note, first.Origin, mirrorName, options.Trust.MirrorPublic)
	if err != nil || mirrorState != first {
		t.Fatal("mirror signature in receipt", err)
	}

	idleSubmit(t, ca, 2)
	next, found, err := runtime.Journal.Prepare(2)
	if err != nil || !found {
		t.Fatalf("next preparation: found=%t err=%v", found, err)
	}
	proof, err := runtime.Journal.ConsistencyProof(first.Size, next.Candidate.Size)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := options.Guard.Reserve(ctx, next.ID, next.Candidate, proof); err != nil {
		t.Fatal(err)
	}
	nextCA, err := runtime.View.SignCheckpoint(ctx, next.ID, next.Candidate, proof, uint64(time.Now().Unix()))
	if err != nil {
		t.Fatal(err)
	}
	records, err := runtime.Journal.MirrorRecords(first.Size, next.Candidate.Size, 2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := options.Mirror.Apply(ctx, next.Candidate, records, proof, nextCA); err != nil {
		t.Fatal(err)
	}
	refresher, ok := runtime.View.(interface {
		RefreshLocalCheckpoint(context.Context, checkpoint.State) (cosign.Signature, error)
	})
	if !ok {
		t.Fatal("the real local view has no refresh capability")
	}
	if _, err := refresher.RefreshLocalCheckpoint(ctx, first); err == nil {
		t.Fatal("an advanced cosigner timestamped an older tree as its current view")
	}
	// Both real signing views now point to the unpublished successor. Public
	// promotion must retain the earlier original note rather than require them
	// to sign or report the earlier state as their current head.
	public := idleSource(t, ca, "")
	public.MaxCheckpointAge = time.Hour
	public.LDPEnabled = false
	if err := public.Promote(ctx); err != nil {
		t.Fatal("advanced signing views hid the published receipt", err)
	}
	server := httptest.NewTLSServer(public.Handler())
	defer server.Close()
	client := server.Client()
	client.Timeout = 300 * time.Second
	response, err := client.Get(server.URL + "/1/checkpoint")
	if err != nil {
		t.Fatal(err)
	}
	data, readErr := io.ReadAll(io.LimitReader(response.Body, (64<<10)+1))
	closeErr := response.Body.Close()
	if readErr != nil || closeErr != nil || response.StatusCode != http.StatusOK ||
		!bytes.Equal(data, note) {
		t.Fatalf("original published bytes: status=%d read=%v close=%v",
			response.StatusCode, readErr, closeErr)
	}
	_, retainedCA, err := cosign.ParseCheckpointNote(data, first.Origin, caName, options.Trust.CAPublic)
	if err != nil || retainedCA.Timestamp != caSignature.Timestamp ||
		!bytes.Equal(retainedCA.Bytes, caSignature.Bytes) {
		t.Fatal("original CA signature replaced", err)
	}
	_, retainedMirror, err := cosign.ParseCheckpointNote(data, first.Origin, mirrorName, options.Trust.MirrorPublic)
	if err != nil || retainedMirror.Timestamp != mirrorSignature.Timestamp ||
		!bytes.Equal(retainedMirror.Bytes, mirrorSignature.Bytes) {
		t.Fatal("original mirror signature replaced", err)
	}
	wrong := idleSource(t, ca, "")
	wrong.Source.CAPublic = options.Trust.MirrorPublic
	if err := wrong.Promote(ctx); err == nil {
		t.Fatal("stored note accepted under an unconfigured signer")
	}
	foreign := idleSource(t, ca, "")
	foreign.Source.LogNumber++
	if err := foreign.Promote(ctx); err == nil {
		t.Fatal("stored note accepted for another log number")
	}
	small := idleSource(t, ca, "")
	small.Source.Limits.MaxResponseBytes = len(note) - 1
	if err := small.Promote(ctx); err == nil {
		t.Fatal("receipt above public response limit accepted")
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if err := public.Promote(canceled); !errors.Is(err, context.Canceled) {
		t.Fatalf("promotion lost cancellation: %v", err)
	}
	// Re-reading a persisted note cannot renew its signing time. Tighten only
	// this test reader's age policy; no clock or signature is modified.
	public.MaxCheckpointAge = time.Nanosecond
	if err := public.Promote(ctx); err != nil {
		t.Fatal(err)
	}
	response, err = client.Get(server.URL + "/1/checkpoint")
	if err != nil {
		t.Fatal(err)
	}
	if err := response.Body.Close(); err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusServiceUnavailable {
		t.Fatal("reading the receipt falsely renewed its freshness")
	}
	// Normal coordination can now commit the exact already signed successor.
	if advanced, err := runtime.Worker.Step(ctx); err != nil || !advanced {
		t.Fatalf("successor publication: advanced=%t err=%v", advanced, err)
	}
	state, nextNote, found, err := runtime.Journal.PublishedCheckpoint()
	if err != nil || !found || state != next.Candidate.State || bytes.Equal(nextNote, note) {
		t.Fatalf("successor receipt: found=%t err=%v", found, err)
	}
	stored, found, err := runtime.Issuer.StoredACMECertificate(request)
	if err != nil || !found || !bytes.Equal(stored, original) {
		t.Fatalf("published certificate changed: found=%t err=%v", found, err)
	}
}

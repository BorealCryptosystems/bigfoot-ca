// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package ca

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ldp"
)

// An unpublished next checkpoint must not expire a previously issued
// certificate's public proof. The CA, guard, mirror, stores and signatures are
// real; only advancement of the next checkpoint is deliberately withheld.
func TestMTCPublishedCertificateSurvivesPendingCheckpoint(t *testing.T) {
	runConfiguredMTCServiceCase(t, nil, nil,
		func(t *testing.T, ca *CA, err error, _ *config.Config,
			internal mtcOptions, _ []net.Listener,
		) {
			if err != nil {
				t.Fatal(err)
			}
			ctx := context.Background()
			runtime := ca.mtc.runtime
			request := idleSubmit(t, ca, 1)
			if advanced, err := runtime.Worker.Step(ctx); err != nil || !advanced {
				t.Fatalf("initial checkpoint: advanced=%t err=%v", advanced, err)
			}
			if advanced, err := runtime.Landmark.Step(time.Now()); err != nil || !advanced {
				t.Fatalf("initial landmark: advanced=%t err=%v", advanced, err)
			}
			original, err := runtime.Issuer.Complete(ctx, request, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			policy := idleProofPolicy(internal.Runtime.Trust)
			source, err := certificate.ParseGenericSource(original, policy)
			if err != nil {
				t.Fatal(err)
			}
			public := idleSource(t, ca, "")
			if err := public.Promote(ctx); err != nil {
				t.Fatal(err)
			}
			published, err := runtime.Journal.Published()
			if err != nil || published.Size != 1 {
				t.Fatalf("published prefix: size=%d err=%v", published.Size, err)
			}

			server := httptest.NewTLSServer(public.Handler())
			defer server.Close()
			client := server.Client()
			client.Timeout = 300 * time.Second
			readProof := func() ldp.Response {
				t.Helper()
				response, err := client.Get(server.URL + "/1/ldp?st=0&ed=1")
				if err != nil {
					t.Fatal(err)
				}
				data, readErr := io.ReadAll(io.LimitReader(response.Body, (64<<10)+1))
				closeErr := response.Body.Close()
				if readErr != nil || closeErr != nil || response.StatusCode != http.StatusOK {
					t.Fatalf("published proof unavailable: HTTP=%d read=%v close=%v",
						response.StatusCode, readErr, closeErr)
				}
				proof, err := ldp.ParseResponse(data, ldp.Limits{
					MaxResponseBytes:   64 << 10,
					MaxCheckpointBytes: 64 << 10,
					MaxLandmarkBytes:   64 << 10,
					MaxProofs:          8,
					MaxHashesPerProof:  96,
					MaxSignatures:      2,
				})
				if err != nil || len(proof.Checkpoint.Signatures) != 2 ||
					proof.Checkpoint.Size != published.Size || proof.Checkpoint.Root != published.Root {
					t.Fatalf("published proof identity: %v", err)
				}
				if _, err := ldp.AuthenticateResponse(proof, source, policy, time.Now(),
					ldp.Freshness{MaxAge: public.MaxCheckpointAge}, 64<<10, 256); err != nil {
					t.Fatalf("published certificate proof is not valid: %v", err)
				}
				return proof
			}
			initial := readProof()
			idleSubmit(t, ca, 2)
			prepared, found, err := runtime.Journal.Prepare(2)
			if err != nil || !found || prepared.Candidate.Size != 2 ||
				prepared.Candidate.PreviousSize != published.Size ||
				prepared.Candidate.PreviousRoot != published.Root {
				t.Fatalf("next checkpoint fixture: found=%t err=%v", found, err)
			}
			readProof()

			// Wait for the actual signed timestamps to expire, without
			// changing the clock, a trust limit, or a persisted signature.
			latest := max(initial.Checkpoint.Signatures[0].Timestamp,
				initial.Checkpoint.Signatures[1].Timestamp)
			expiry := time.Unix(int64(latest), 0).Add(public.MaxCheckpointAge)
			if delay := time.Until(expiry.Add(100 * time.Millisecond)); delay > 0 {
				time.Sleep(delay)
			}
			if _, err := ldp.AuthenticateResponse(initial, source, policy, time.Now(),
				ldp.Freshness{MaxAge: public.MaxCheckpointAge}, 64<<10, 256); err == nil {
				t.Fatal("expired original proof was accepted")
			}
			if err := public.Promote(ctx); err != nil {
				t.Fatalf("pending checkpoint blocked renewal of the published proof: %v", err)
			}
			refreshed := readProof()
			for _, signature := range refreshed.Checkpoint.Signatures {
				if signature.Timestamp <= latest {
					t.Fatal("published proof was not independently refreshed")
				}
			}
			current, err := runtime.Journal.Published()
			if err != nil || current != published {
				t.Fatalf("proof refresh changed the published prefix: %v", err)
			}
			pending, found, err := runtime.Journal.Pending()
			if err != nil || !found || pending != prepared {
				t.Fatalf("proof refresh altered the pending checkpoint: %v", err)
			}
			stored, found, err := runtime.Issuer.StoredACMECertificate(request)
			if err != nil || !found || !bytes.Equal(stored, original) {
				t.Fatalf("proof refresh changed the issued certificate: %v", err)
			}
		})
}

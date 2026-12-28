// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/errs"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
	"github.com/stretchr/testify/require"
)

// The business handler executes normally; only its network response is lost.
type lostRevocationResponse struct {
	http.ResponseWriter
	status int
}

func (w *lostRevocationResponse) WriteHeader(status int) {
	w.status = status
}

func (w *lostRevocationResponse) Write(data []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return len(data), nil
}

func newSLHRevocationInput(t *testing.T, f revocationClientFixture, profile slhdsa.Profile) (observedLeaf, *slhdsa.PrivateKey, api.SLHProofV1ClientInput) {
	t.Helper()
	limits := composite.DERLimits{MaxBytes: composite.MaxTransportChainDERBytes, MaxDepth: 32, MaxElements: 10000}
	key, err := slhdsa.GenerateKey(rand.Reader, profile)
	require.NoError(t, err)
	template := &x509.CertificateRequest{Subject: pkix.Name{CommonName: "slh-revoke.example"}, DNSNames: []string{"slh-revoke.example"}}
	der, err := composite.CreateSLHCertificateRequest(template, key, limits)
	require.NoError(t, err)
	leaf := f.client.issueTyped(t, "slh-revoke.example", der)
	request, err := json.Marshal(map[string]any{"serial": leaf.cert.SerialNumber.String(), "issuanceId": leaf.id.String(), "passive": true, "reasonCode": 5})
	require.NoError(t, err)
	input := api.SLHProofV1ClientInput{
		AuthenticationLeafDER: leaf.cert.Raw, Signer: key, Issuer: transitionID,
		AuthorityID: f.config.AuthorityConfig.AuthorityID, Operation: "revoke",
		Method: http.MethodPost, Route: "x509.revoke", Parameters: map[string]string{},
		Request: request, Policy: f.config.EffectiveSLHProofPolicy(), DERLimits: limits, Now: time.Now().UTC(),
	}
	return leaf, key, input
}

func TestRoutedSLHRevocation(t *testing.T) {
	for _, mode := range []slhdsa.Mode{slhdsa.Pure, slhdsa.Hash} {
		profile, err := slhdsa.ProfileFor(slhdsa.SHA2_128f, mode)
		require.NoError(t, err)
		t.Run(profile.String(), func(t *testing.T) {
			for _, published := range []bool{false, true} {
				f := newRevocationProfileFixture(t, profile.String(), false, revocationFixtureOptions{Publish: published})
				client, err := NewClient(f.client.base, WithTransport(f.client.http.Transport), WithTimeout(300*time.Second))
				require.NoError(t, err)
				for _, presentation := range []string{"presented", "reference"} {
					t.Run(presentation, func(t *testing.T) {
						leaf, _, input := newSLHRevocationInput(t, f, profile)
						if presentation == "presented" {
							input.PresentedDER = [][]byte{leaf.cert.Raw, leaf.issuer.Raw}
						} else {
							input.Request = json.RawMessage(`{"issuanceId":"` + leaf.id.String() + `","passive":true}`)
						}
						body, err := api.BuildSLHProofV1Envelope(input)
						require.NoError(t, err)
						before := f.posts.Load()
						result, err := client.RevokeWithSLHProofV1(t.Context(), body, 1<<20, 1<<20)
						require.Equal(t, before+1, f.posts.Load())
						require.NoError(t, err)
						require.Equal(t, leaf.id.String(), result.IssuanceID)
						require.NotNil(t, result.Published)
						require.Equal(t, published, *result.Published)
						recorded, err := f.store.Revocation(leaf.id)
						require.NoError(t, err)
						// Explicit adversarial replay, never a client retry.
						_, err = client.RevokeWithSLHProofV1(t.Context(), body, 1<<20, 1<<20)
						var status *errs.Error
						require.ErrorAs(t, err, &status)
						require.Equal(t, 401, status.StatusCode())
						require.Equal(t, before+2, f.posts.Load())
						after, err := f.store.Revocation(leaf.id)
						require.NoError(t, err)
						require.Equal(t, recorded, after)
					})
				}
			}
		})
	}
}

func TestRoutedSLHRevocationRefusals(t *testing.T) {
	profile, err := slhdsa.ProfileFor(slhdsa.SHA2_128f, slhdsa.Pure)
	require.NoError(t, err)
	f := newRevocationProfileFixture(t, profile.String(), false)
	client, err := NewClient(f.client.base, WithTransport(f.client.http.Transport), WithTimeout(300*time.Second))
	require.NoError(t, err)
	leaf, _, input := newSLHRevocationInput(t, f, profile)
	other, _, _ := newSLHRevocationInput(t, f, profile)
	for _, mode := range []string{"foreign-object", "serial-mismatch", "wrong-provisioner", "wrong-authority", "wrong-route", "tampered-request", "invalid-reason", "empty-reference", "empty-serial", "oversized-serial", "missing-proof"} {
		t.Run(mode, func(t *testing.T) {
			attempt := input
			want := 401
			switch mode {
			case "foreign-object":
				attempt.Request = json.RawMessage(`{"issuanceId":"` + other.id.String() + `","passive":true}`)
				want = 404
			case "serial-mismatch":
				attempt.Request = json.RawMessage(`{"issuanceId":"` + leaf.id.String() + `","serial":"` + other.cert.SerialNumber.String() + `","passive":true}`)
				want = 409
			case "wrong-provisioner":
				attempt.Issuer = "foreign-provisioner"
			case "wrong-authority":
				attempt.AuthorityID = "foreign-authority"
			case "wrong-route":
				attempt.Operation, attempt.Route = "renew", "x509.renew"
			case "empty-reference":
				attempt.Request = json.RawMessage(`{"issuanceId":"","serial":"` + leaf.cert.SerialNumber.String() + `","passive":true}`)
				want = 400
			case "empty-serial":
				attempt.Request = json.RawMessage(`{"issuanceId":"` + leaf.id.String() + `","serial":"","passive":true}`)
				want = 400
			case "oversized-serial":
				attempt.Request = json.RawMessage(`{"serial":"111111111111111111111111111111111111111111111111111111111111111111","passive":true}`)
				want = 400
			case "invalid-reason":
				attempt.Request = json.RawMessage(`{"issuanceId":"` + leaf.id.String() + `","passive":true,"reasonCode":7}`)
				want = 400
			}
			body, err := api.BuildSLHProofV1Envelope(attempt)
			require.NoError(t, err)
			if mode == "tampered-request" || mode == "missing-proof" {
				var envelope map[string]json.RawMessage
				require.NoError(t, json.Unmarshal(body, &envelope))
				if mode == "tampered-request" {
					envelope["request"] = json.RawMessage(`{"issuanceId":"` + other.id.String() + `","passive":true}`)
				} else {
					delete(envelope, "proof")
					want = 400
				}
				body, err = json.Marshal(envelope)
				require.NoError(t, err)
			}
			before := f.posts.Load()
			// Exercise the server directly even for a body the SDK rejects locally.
			_, err = client.sendSLHProofV1(t.Context(), "/revoke", body, 1<<20, 1<<20, http.StatusOK)
			require.Equal(t, before+1, f.posts.Load())
			var status *errs.Error
			require.ErrorAs(t, err, &status)
			require.Equal(t, want, status.StatusCode())
			for _, target := range []observedLeaf{leaf, other} {
				_, err = f.store.Revocation(target.id)
				require.ErrorIs(t, err, registry.ErrMissing)
			}
		})
	}
	f = newRevocationProfileFixture(t, profile.String(), false, revocationFixtureOptions{DenySelf: true})
	leaf, _, input = newSLHRevocationInput(t, f, profile)
	client, err = NewClient(f.client.base, WithTransport(f.client.http.Transport), WithTimeout(300*time.Second))
	require.NoError(t, err)
	body, err := api.BuildSLHProofV1Envelope(input)
	require.NoError(t, err)
	_, err = client.RevokeWithSLHProofV1(t.Context(), body, 1<<20, 1<<20)
	var status *errs.Error
	require.ErrorAs(t, err, &status)
	require.Equal(t, 403, status.StatusCode())
	_, err = f.store.Revocation(leaf.id)
	require.ErrorIs(t, err, registry.ErrMissing)
}

func TestRoutedSLHRevocationConcurrency(t *testing.T) {
	profile, err := slhdsa.ProfileFor(slhdsa.SHA2_128f, slhdsa.Pure)
	require.NoError(t, err)
	f := newRevocationProfileFixture(t, profile.String(), false)
	leaf, _, input := newSLHRevocationInput(t, f, profile)
	client, err := NewClient(f.client.base, WithTransport(f.client.http.Transport), WithTimeout(300*time.Second))
	require.NoError(t, err)
	body, err := api.BuildSLHProofV1Envelope(input)
	require.NoError(t, err)
	start := make(chan struct{})
	results := make(chan error, 2)
	var workers sync.WaitGroup
	for range 2 {
		workers.Go(func() {
			<-start
			_, err := client.RevokeWithSLHProofV1(t.Context(), body, 1<<20, 1<<20)
			results <- err
		})
	}
	close(start)
	workers.Wait()
	close(results)
	passed, refused := 0, 0
	for err := range results {
		if err == nil {
			passed++
		} else {
			var status *errs.Error
			require.ErrorAs(t, err, &status)
			require.Equal(t, 401, status.StatusCode())
			refused++
		}
	}
	require.Equal(t, 1, passed)
	require.Equal(t, 1, refused)
	require.Equal(t, int64(2), f.posts.Load())
	_, err = f.store.Revocation(leaf.id)
	require.NoError(t, err)
}

func TestRoutedSLHRevocationLostResponse(t *testing.T) {
	profile, err := slhdsa.ProfileFor(slhdsa.SHA2_128f, slhdsa.Pure)
	require.NoError(t, err)
	f := newRevocationProfileFixture(t, profile.String(), false, revocationFixtureOptions{LoseResponse: true})
	leaf, _, input := newSLHRevocationInput(t, f, profile)
	client, err := NewClient(f.client.base, WithTransport(f.client.http.Transport), WithTimeout(300*time.Second))
	require.NoError(t, err)
	body, err := api.BuildSLHProofV1Envelope(input)
	require.NoError(t, err)
	result, err := client.RevokeWithSLHProofV1(t.Context(), body, 1<<20, 1<<20)
	require.Error(t, err)
	require.Nil(t, result)
	var status *errs.Error
	require.False(t, errors.As(err, &status), "transport loss must not invent an HTTP refusal")
	require.Equal(t, int64(1), f.posts.Load())
	require.Equal(t, int64(200), f.replyStatus.Load())
	_, err = f.store.Revocation(leaf.id)
	require.NoError(t, err)
}

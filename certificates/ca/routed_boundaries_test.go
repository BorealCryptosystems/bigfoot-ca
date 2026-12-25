// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

// Run the real HTTP handler synchronously at an exact instant. No socket,
// scheduler timing or rounding assumption determines the boundary verdict.
func TestRoutedTime(t *testing.T) {
	for _, grace := range []int64{0, 10} {
		name := "zero"
		if grace != 0 {
			name = "finite"
		}
		t.Run(name, func(t *testing.T) {
			runRoutedTime(t, grace)
		})
	}
}

func runRoutedTime(t *testing.T, grace int64) {
	cfg := budgetAuthorityConfig(t)
	native, acme, public := budgetListener(t), budgetListener(t), budgetListener(t)
	cfg.Address = native.Addr().String()
	cfg.InsecureAddress = public.Addr().String()
	cfg.CRL = &config.CRLConfig{Enabled: true, CacheDuration: &provisioner.Duration{Duration: time.Hour}}
	cfg.AuthorityConfig.AuthorityID = uuid.NewString()
	cfg.AuthorityConfig.SLHProof = &config.SLHProofOptions{Enabled: true}
	require.Equal(t, boundProvisioner, enableBoundOrders(t, cfg, acme))
	signer := transitionSigner(t, cfg)
	ps := cfg.AuthorityConfig.Provisioners
	jwk := ps[len(ps)-1].(*provisioner.JWK)
	after := grace > 0
	jwk.Claims = &provisioner.Claims{
		AllowRenewalAfterExpiry: &after,
		DefaultTLSDur:           &provisioner.Duration{Duration: 15 * time.Minute},
	}
	const alg = "SLH-DSA-SHA2-128f"
	jwk.SignaturePolicy.AllowedProfiles = append(jwk.SignaturePolicy.AllowedProfiles, alg)
	first := makeTransitionIssuer(t, "one", cfg.InsecureAddress, false)
	f := transitionSite(t, first)
	f.openTransition(t, cfg, nil)
	first.register(t, f.store)
	rights := decision.Rights{Issue: decision.Allow, Renew: decision.Allow}
	f.transitionPolicy(t, []transitionIssuer{first}, first.spec.CRLScope, rights, true, grace, decision.Algorithm{Name: alg})
	instance, err := New(cfg, WithQuiet(true), WithLocalStoreInitialization(true), WithIssuerService(f.service))
	require.NoError(t, err)
	roots := serveBudgetListener(t, instance, instance.srv, native)
	serveBudgetListener(t, instance, instance.acmeSrv, acme)
	serveBudgetListener(t, instance, instance.insecureSrv, public)
	client := newTransitionClient(t, cfg, roots, signer)
	limits := composite.DERLimits{MaxBytes: composite.MaxTransportChainDERBytes, MaxDepth: 32, MaxElements: 10000}
	type boundary struct {
		name   string
		offset time.Duration
		status int
	}
	window := time.Duration(grace) * time.Second
	cases := []boundary{
		{"early", -time.Second, 401},
		{"notAfter", 0, 201},
		{"expired", window + time.Second, 403},
	}
	if grace > 0 {
		cases = append(cases, boundary{"inclusive", window, 201})
	}
	type probe struct {
		when time.Time
		run  func(*testing.T)
	}
	var probes []probe
	for _, kind := range []string{"token", "SLH"} {
		for _, tc := range cases {

			const name = "boundary.example"
			var old observedLeaf
			var build func(*testing.T) (http.Header, []byte)
			if kind == "token" {
				key := transitionKey(t, false)
				old = client.issueWithKey(t, name, key, uuid.Nil, 201)
				build = func(t *testing.T) (http.Header, []byte) {
					return holderToken(t, old, key, "/renew"), nil
				}
			} else {
				profile, err := slhdsa.ProfileFor(slhdsa.SHA2_128f, slhdsa.Pure)
				require.NoError(t, err)
				key, err := slhdsa.GenerateKey(rand.Reader, profile)
				require.NoError(t, err)
				template := &x509.CertificateRequest{Subject: pkix.Name{CommonName: name}, DNSNames: []string{name}}
				der, err := composite.CreateSLHCertificateRequest(template, key, limits)
				require.NoError(t, err)
				old = client.issueTyped(t, name, der)
				build = func(t *testing.T) (http.Header, []byte) {
					input := api.SLHProofV1ClientInput{
						AuthenticationLeafDER: old.cert.Raw, Signer: key, Issuer: transitionID,
						AuthorityID: cfg.AuthorityConfig.AuthorityID, Operation: "renew",
						Method: http.MethodPost, Route: "x509.renew", Parameters: map[string]string{},
						Request: json.RawMessage("{}"), Policy: cfg.EffectiveSLHProofPolicy(), DERLimits: limits, Now: time.Now().UTC(),
					}
					body, err := api.BuildSLHProofV1Envelope(input)
					require.NoError(t, err)
					return http.Header{"Content-Type": {api.SLHProofV1MediaType}}, body
				}
			}
			when := old.cert.NotAfter.Add(tc.offset)
			if tc.offset < 0 {
				when = old.cert.NotBefore.Add(tc.offset)
			}
			probes = append(probes, probe{when: when, run: func(t *testing.T) {
				t.Log(kind, tc.name)
				time.Sleep(time.Until(when))
				require.True(t, time.Now().Equal(when))
				headers, body := build(t)
				req := httptest.NewRequestWithContext(instance.srv.BaseContext(nil), http.MethodPost, client.base+"renew", bytes.NewReader(body))
				req.Header = headers
				resp := httptest.NewRecorder()
				instance.srv.Handler.ServeHTTP(resp, req)
				require.Equal(t, tc.status, resp.Code)
				if tc.status == 201 {
					var out api.SignResponse
					require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &out))
					require.NotNil(t, out.ServerPEM.Certificate)
					require.NoError(t, out.ServerPEM.CheckSignatureFrom(first.cert))
					require.Equal(t, old.cert.RawSubjectPublicKeyInfo, out.ServerPEM.RawSubjectPublicKeyInfo)
				} else {
					require.NotContains(t, resp.Body.String(), "BEGIN CERTIFICATE")
				}
			}})
		}
	}
	slices.SortFunc(probes, func(left, right probe) int { return left.when.Compare(right.when) })
	synctest.Test(t, func(t *testing.T) {
		defer f.closeTransition()
		for _, item := range probes {
			item.run(t)
		}
	})
}

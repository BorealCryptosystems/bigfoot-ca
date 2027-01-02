// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"testing"
	"time"

	gojose "github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/errs"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

func sdkSelectionToken(t *testing.T, signer gojose.Signer, subject string, der []byte, selector *string) string {
	t.Helper()
	return sdkGroupToken(t, signer, subject, der, selector, nil)
}

func sdkGroupToken(t *testing.T, signer gojose.Signer, subject string, der []byte, selector, group *string) string {
	t.Helper()
	now := time.Now().Unix()
	digest := sha256.Sum256(der)
	claims := map[string]any{
		"jti": uuid.NewString(), "iss": "witness", "sub": subject,
		"aud": "https://127.0.0.1/1.0/sign", "iat": now, "nbf": now - 1, "exp": now + 120,
		"sans": []string{subject},
		"cnf":  map[string]string{"x5rt#S256": base64.RawURLEncoding.EncodeToString(digest[:])},
	}
	if selector != nil {
		claims["issuerGeneration"] = *selector
	}
	if group != nil {
		claims["population"] = *group
	}
	payload, err := json.Marshal(claims)
	require.NoError(t, err)
	signed, err := signer.Sign(payload)
	require.NoError(t, err)
	ott, err := signed.CompactSerialize()
	require.NoError(t, err)
	return ott
}

func TestRoutedSDKSelection(t *testing.T) {
	exerciseRoutedSelection(t, "", selectionSign)
}

func TestRoutedCLISelection(t *testing.T) {
	binary := os.Getenv("BIGFOOT_CLI_BIN")
	if binary == "" {
		t.Skip("requires the real CLI binary")
	}
	exerciseRoutedSelection(t, binary, selectionSign)
}

func TestRoutedCLITokenSelection(t *testing.T) {
	binary := os.Getenv("BIGFOOT_CLI_BIN")
	if binary == "" {
		t.Skip("requires the real CLI binary")
	}
	exerciseRoutedSelection(t, binary, selectionToken)
}

func TestRoutedCLICertificateSelection(t *testing.T) {
	binary := os.Getenv("BIGFOOT_CLI_BIN")
	if binary == "" {
		t.Skip("requires the real CLI binary")
	}
	exerciseRoutedSelection(t, binary, selectionCertificate)
}

type selectionCLIFlow uint8

const (
	selectionSign selectionCLIFlow = iota
	selectionToken
	selectionCertificate
)

func exerciseRoutedSelection(t *testing.T, binary string, mode selectionCLIFlow) {
	t.Helper()
	cfg := budgetAuthorityConfig(t)
	if mode == selectionCertificate {
		cfg.AuthorityConfig.Template = &config.ASN1DN{}
	}
	native, acme, public := budgetListener(t), budgetListener(t), budgetListener(t)
	cfg.Address = native.Addr().String()
	cfg.InsecureAddress = public.Addr().String()
	cfg.CRL = &config.CRLConfig{Enabled: true, CacheDuration: &provisioner.Duration{Duration: time.Hour}}
	require.Equal(t, boundProvisioner, enableBoundOrders(t, cfg, acme))
	signer, private := transitionSignerWithKey(t, cfg)
	pairName, err := composite.MLDSA44Ed25519.Name()
	require.NoError(t, err)
	const slhName = "SLH-DSA-SHA2-128f"
	ps := cfg.AuthorityConfig.Provisioners
	p := ps[len(ps)-1].(*provisioner.JWK)
	p.SignaturePolicy.AllowedProfiles = append(p.SignaturePolicy.AllowedProfiles, pairName, slhName)
	passwordPath := ""
	if binary != "" {
		passwordPath = prepareSelectionProvisioner(t, p, private)
	}
	first := makeTransitionIssuer(t, "selected", cfg.InsecureAddress, false)
	second := makeTransitionIssuer(t, "default", cfg.InsecureAddress, false)
	f := transitionSite(t, first)
	f.openTransition(t, cfg, nil)
	first.register(t, f.store)
	f.transition(t, []transitionIssuer{first}, first.spec.CRLScope)
	second.register(t, f.store)
	f.transitionRights(t, []transitionIssuer{first, second}, second.spec.CRLScope, decision.Rights{Issue: decision.Allow},
		decision.Algorithm{Name: "ML-DSA-65"}, decision.Algorithm{Name: pairName}, decision.Algorithm{Name: slhName})
	instance, err := New(cfg, WithQuiet(true), WithLocalStoreInitialization(true), WithIssuerService(f.service))
	require.NoError(t, err)
	roots := serveBudgetListener(t, instance, instance.srv, native)
	serveBudgetListener(t, instance, instance.acmeSrv, acme)
	serveBudgetListener(t, instance, instance.insecureSrv, public)
	transport := newTransitionClient(t, cfg, roots, signer)
	client, err := NewClient("https://"+cfg.Address, WithTransport(transport.http.Transport), WithTimeout(300*time.Second))
	require.NoError(t, err)
	limits := composite.DERLimits{MaxBytes: composite.MaxTransportChainDERBytes, MaxDepth: 32, MaxElements: 10000}
	const subject = "selected.example"
	// Include this fixture's configured defaults in the signed subject. The
	// CLI correctly refuses a CA-added subject attribute not present in a CSR.
	template := &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: subject},
		DNSNames: []string{subject},
	}
	if dn := cfg.AuthorityConfig.Template; dn.Country != "" {
		template.Subject.Country = []string{dn.Country}
		template.Subject.Organization = []string{dn.Organization}
		template.Subject.Locality = []string{dn.Locality}
	}
	for _, profile := range []string{"ECDSA", "ML-DSA-65", pairName, slhName} {
		t.Run(profile, func(t *testing.T) {
			var der []byte
			var send func(context.Context, *api.SignRequest) (*api.SignResponse, error)
			switch profile {
			case pairName:
				key, err := composite.Generate(composite.MLDSA44Ed25519)
				require.NoError(t, err)
				defer key.Destroy()
				der, err = composite.CreateCertificateRequest(template, key, limits)
				require.NoError(t, err)
				send = func(ctx context.Context, request *api.SignRequest) (*api.SignResponse, error) {
					return client.SignCompositeWithLimit(ctx, request, 1<<20)
				}
			case slhName:
				profile, err := slhdsa.ProfileFor(slhdsa.SHA2_128f, slhdsa.Pure)
				require.NoError(t, err)
				key, err := slhdsa.GenerateKey(rand.Reader, profile)
				require.NoError(t, err)
				der, err = composite.CreateSLHCertificateRequest(template, key, limits)
				require.NoError(t, err)
				send = func(ctx context.Context, request *api.SignRequest) (*api.SignResponse, error) {
					return client.SignSLHWithLimit(ctx, request, 1<<20)
				}
			default:
				der, err = x509.CreateCertificateRequest(rand.Reader, template, transitionKey(t, profile == "ML-DSA-65"))
				require.NoError(t, err)
				send = client.SignWithContext
			}
			selected := first.spec.Path.Generation.String()
			if binary != "" {
				t.Run("CLI", func(t *testing.T) {
					if mode == selectionCertificate {
						exerciseSelectedCertificateCLI(t, binary, cfg, instance, f, first, second, passwordPath, profile, limits)
					} else {
						exerciseSelectedCLI(t, binary, cfg, instance, f, first, second, passwordPath, der, limits, mode == selectionToken)
					}
				})
			}
			other := second.spec.Path.Generation.String()
			unknown := uuid.NewString()
			empty := ""
			for _, tc := range []struct {
				name            string
				selected, claim *string
				status          int
				issuer          transitionIssuer
			}{
				{"default", nil, nil, 201, second},
				{"explicit", &selected, &selected, 201, first},
				{"unsigned choice", &selected, nil, 403, first},
				{"contradictory choice", &selected, &other, 403, first},
				{"unassigned choice", &unknown, &unknown, 403, first},
				{"explicit empty", &empty, &empty, 400, first},
			} {
				t.Run(tc.name, func(t *testing.T) {
					request := &api.SignRequest{
						CsrPEM: api.NewCertificateRequest(&x509.CertificateRequest{Raw: der}),
						OTT:    sdkSelectionToken(t, signer, subject, der, tc.claim), IssuerGeneration: tc.selected,
					}
					response, err := send(t.Context(), request)
					if tc.status != http.StatusCreated {
						require.Nil(t, response)
						var denied *errs.Error
						require.ErrorAs(t, err, &denied)
						require.Equal(t, tc.status, denied.StatusCode())
						require.NotContains(t, err.Error(), request.OTT)
						return
					}
					require.NoError(t, err)
					require.Len(t, response.CertChainPEM, 2)
					require.Equal(t, tc.issuer.cert.Raw, response.CaPEM.Raw)
					require.NoError(t, composite.CheckMixedIssuer(response.ServerPEM.Raw, response.CaPEM.Raw, limits))
					stored, err := f.store.ByLeaf(response.ServerPEM.Raw)
					require.NoError(t, err)
					require.Equal(t, tc.issuer.spec.Path, stored.Request.Path)
					require.Equal(t, stored.ID.String(), response.IssuanceID)
				})
			}
		})
	}
	// Changing a provisioner to a fixed assignment must not silently ignore
	// the selector sent by a previously selectable client.
	f.transitionPolicy(t, []transitionIssuer{first, second}, registry.Digest{}, decision.Rights{Issue: decision.Allow}, true, 0,
		decision.Algorithm{Name: "ML-DSA-65"}, decision.Algorithm{Name: pairName}, decision.Algorithm{Name: slhName})
	der, err := x509.CreateCertificateRequest(rand.Reader, template, transitionKey(t, false))
	require.NoError(t, err)
	selected := first.spec.Path.Generation.String()
	response, err := client.SignWithContext(t.Context(), &api.SignRequest{
		CsrPEM: api.NewCertificateRequest(&x509.CertificateRequest{Raw: der}),
		OTT:    sdkSelectionToken(t, signer, subject, der, &selected), IssuerGeneration: &selected,
	})
	require.Nil(t, response)
	var denied *errs.Error
	require.ErrorAs(t, err, &denied)
	require.Equal(t, http.StatusForbidden, denied.StatusCode())
}

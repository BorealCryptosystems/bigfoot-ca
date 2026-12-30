// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/issuers"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/x509util"
	gojose "github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func TestRoutedServiceAccount(t *testing.T) { testRoutedServiceAccount(t, false) }

func TestRoutedServiceAccountTokenRevocation(t *testing.T) { testRoutedServiceAccount(t, true) }

func testRoutedServiceAccount(t *testing.T, tokenRevocation bool) {
	t.Helper()
	cfg := budgetAuthorityConfig(t)
	native, public := budgetListener(t), budgetListener(t)
	cfg.Address, cfg.InsecureAddress = native.Addr().String(), public.Addr().String()
	cfg.CRL = &config.CRLConfig{Enabled: true, CacheDuration: &provisioner.Duration{Duration: time.Hour}}
	credentialKey := transitionKey(t, false)
	publicKey, err := x509.MarshalPKIXPublicKey(credentialKey.Public())
	require.NoError(t, err)
	p := &provisioner.K8sSA{Type: "K8sSA", Name: "service-accounts", PubKeys: pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: publicKey})}
	cfg.AuthorityConfig.Provisioners = append(cfg.AuthorityConfig.Provisioners, p)
	first := makeTransitionIssuer(t, "service-account", cfg.InsecureAddress, false)
	f := transitionSite(t, first)
	f.openTransition(t, cfg, nil)
	first.register(t, f.store)
	const subject = "system:serviceaccount:demo:worker"
	principalFor := func(sub string) registry.Digest {
		encoded, err := json.Marshal([]any{p.GetType(), p.GetID(), "kubernetes/serviceaccount", sub})
		require.NoError(t, err)
		return sha256.Sum256(append([]byte("bigfoot/native/jwt-principal\x00"), encoded...))
	}
	const otherPopulationSubject = "system:serviceaccount:demo:operator"
	principal := principalFor(subject)
	spec := registry.RevisionSpec{Issuers: []registry.IssuerSpec{first.spec}, Bindings: []registry.IssuerBinding{
		{Protocol: registry.Native, Provisioner: p.GetID(), Fixed: first.spec.Path.Generation, Population: "workloads", Principals: []registry.Digest{principal}},
		{Protocol: registry.Native, Provisioner: p.GetID(), Fixed: first.spec.Path.Generation, Population: "operators", Principals: []registry.Digest{principalFor(otherPopulationSubject)}},
	}}
	mask, ok := decision.ExtendedUsages([]x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth})
	require.True(t, ok)
	scope := decision.Scope{Generation: first.spec.Path.Generation, Signer: first.spec.Profile,
		Subject:  decision.Profile{Algorithm: first.spec.Profile, Usage: x509.KeyUsageDigitalSignature, Extended: mask},
		Protocol: decision.Native, Provisioner: p.GetID(), Population: "workloads"}
	rules := listenerRules(spec.Issuers)
	rules.Certificates = []decision.Policy{{Scope: scope, Global: decision.Rights{Issue: decision.Allow}, CertificateSigning: decision.Permitted}}
	rules.Revocation = []authority.RevocationGrant{{Self: !tokenRevocation, Token: tokenRevocation, Policy: decision.Policy{Scope: scope, Global: decision.Rights{Revoke: decision.Allow}}}}
	other := scope
	other.Population = "operators"
	rules.Certificates = append(rules.Certificates, decision.Policy{Scope: other, Global: decision.Rights{Issue: decision.Allow}, CertificateSigning: decision.Permitted})
	rules.Revocation = append(rules.Revocation, authority.RevocationGrant{Self: !tokenRevocation, Token: tokenRevocation, Policy: decision.Policy{Scope: other, Global: decision.Rights{Revoke: decision.Allow}}})
	f.changeListener(t, spec, rules, []issuers.Source{first.source}, first.spec.CRLScope)
	instance, err := New(cfg, WithQuiet(true), WithLocalStoreInitialization(true), WithIssuerService(f.service))
	require.NoError(t, err)
	roots := serveBudgetListener(t, instance, instance.srv, native)
	serveBudgetListener(t, instance, instance.insecureSrv, public)
	client := newTransitionClient(t, cfg, roots, nil)
	credential := func(sub string, expired ...bool) string {
		t.Helper()
		signer, err := gojose.NewSigner(gojose.SigningKey{Algorithm: gojose.ES256, Key: credentialKey}, nil)
		require.NoError(t, err)
		now := time.Now().Unix()
		if len(expired) != 0 && expired[0] {
			now -= 3600
		}
		data, err := json.Marshal(map[string]any{"iss": "kubernetes/serviceaccount", "sub": sub, "iat": now + 1,
			"nbf": now - 1, "exp": now + 300, "kubernetes.io/serviceaccount/service-account.name": "worker"})
		require.NoError(t, err)
		signed, err := signer.Sign(data)
		require.NoError(t, err)
		token, err := signed.CompactSerialize()
		require.NoError(t, err)
		return token
	}
	token := credential(subject)
	for _, tc := range []struct {
		name, token, selector string
		status                int
	}{
		{"first", token, "", http.StatusCreated},
		{"new-csr-same-credential", token, "", http.StatusCreated},
		{"other-population", credential(otherPopulationSubject), "", http.StatusCreated},
		{"foreign-principal", credential("system:serviceaccount:demo:other"), "", http.StatusForbidden},
		{"selector", token, first.spec.Path.Generation.String(), http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			csr, err := x509util.CreateCertificateRequest("service.example", []string{"service.example"}, transitionKey(t, false))
			require.NoError(t, err)
			body := map[string]any{"csr": api.NewCertificateRequest(csr), "ott": tc.token}
			if tc.selector != "" {
				body["issuerGeneration"] = tc.selector
			}
			data, err := json.Marshal(body)
			require.NoError(t, err)
			req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, client.base+"sign", bytes.NewReader(data))
			require.NoError(t, err)
			req.Header.Set("Content-Type", "application/json")
			response, err := client.http.Do(req)
			require.NoError(t, err)
			result, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
			require.NoError(t, err)
			require.NoError(t, response.Body.Close())
			require.NotContains(t, string(result), tc.token)
			require.Equal(t, tc.status, response.StatusCode, "%s", result)
			if tc.status != http.StatusCreated {
				require.NotContains(t, string(result), "BEGIN CERTIFICATE")
				return
			}
			var issued api.SignResponse
			require.NoError(t, json.Unmarshal(result, &issued))
			require.NoError(t, issued.ServerPEM.CheckSignatureFrom(first.cert))
			reservation, err := f.store.Issuance(uuid.MustParse(issued.IssuanceID))
			require.NoError(t, err)
			expectedPopulation, owner, foreign := "workloads", subject, otherPopulationSubject
			if tc.name == "other-population" {
				expectedPopulation, owner, foreign = "operators", otherPopulationSubject, subject
			}
			require.Equal(t, expectedPopulation, reservation.Request.Assignment.Population)
			require.Equal(t, principalFor(owner), reservation.Request.Principal)
			{
				revoke := func(ott string) int {
					t.Helper()
					body, err := json.Marshal(api.RevokeRequest{IssuanceID: issued.IssuanceID, Serial: issued.ServerPEM.SerialNumber.String(), OTT: ott, Passive: true, ReasonCode: 1})
					require.NoError(t, err)
					req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, client.base+"revoke", bytes.NewReader(body))
					require.NoError(t, err)
					req.Header.Set("Content-Type", "application/json")
					response, err := client.http.Do(req)
					require.NoError(t, err)
					payload, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
					require.NoError(t, err)
					require.NoError(t, response.Body.Close())
					require.NotContains(t, string(payload), ott)
					return response.StatusCode
				}
				require.Equal(t, http.StatusNotFound, revoke(credential("system:serviceaccount:demo:other")))
				require.Equal(t, http.StatusUnauthorized, revoke(credential(owner, true)))
				require.Equal(t, http.StatusNotFound, revoke(credential(foreign)))
				_, err := f.store.Revocation(reservation.ID)
				require.ErrorIs(t, err, registry.ErrMissing)
				if !tokenRevocation {
					require.Equal(t, http.StatusForbidden, revoke(tc.token))
					_, err := f.store.Revocation(reservation.ID)
					require.ErrorIs(t, err, registry.ErrMissing)
					return
				}
				require.Equal(t, http.StatusOK, revoke(tc.token))
				recorded, err := f.store.Revocation(reservation.ID)
				require.NoError(t, err)
				require.NoError(t, instance.auth.ScopedLists().Publish(t.Context(), recorded.Scope))
				raw, err := instance.auth.ScopedLists().Distribution(first.url)
				require.NoError(t, err)
				crl, err := x509.ParseRevocationList(raw)
				require.NoError(t, err)
				require.NoError(t, crl.CheckSignatureFrom(first.cert))
				found := false
				for _, entry := range crl.RevokedCertificateEntries {
					found = found || entry.SerialNumber.Cmp(issued.ServerPEM.SerialNumber) == 0
				}
				require.True(t, found)
			}

		})
	}
}

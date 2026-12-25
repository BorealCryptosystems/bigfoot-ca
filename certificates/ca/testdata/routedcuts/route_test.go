// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

// This test runs only in the isolated Go overlay. The overlay adds a
// counter at the real signature dispatch and transaction interruptions
// to the local registry. No signer, storage engine or server is replaced.
package ca

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
)

func TestRoutedStorageCut(t *testing.T) {
	cfg := budgetAuthorityConfig(t)
	native, acme, public := budgetListener(t), budgetListener(t), budgetListener(t)
	cfg.Address = native.Addr().String()
	cfg.InsecureAddress = public.Addr().String()
	cfg.CRL = &config.CRLConfig{Enabled: true, CacheDuration: &provisioner.Duration{Duration: time.Hour}}
	require.Equal(t, boundProvisioner, enableBoundOrders(t, cfg, acme))
	signer := transitionSigner(t, cfg)
	first := makeTransitionIssuer(t, "one", cfg.InsecureAddress, false)
	f := transitionSite(t, first)
	guard := f.openTransition(t, cfg, nil)
	first.register(t, f.store)
	rights := decision.Rights{Issue: decision.Allow, Renew: decision.Allow}
	f.transitionPolicy(t, []transitionIssuer{first}, first.spec.CRLScope, rights, true, 0)
	instance, err := New(cfg, WithQuiet(true), WithLocalStoreInitialization(true), WithIssuerService(f.service))
	require.NoError(t, err)
	roots := serveBudgetListener(t, instance, instance.srv, native)
	serveBudgetListener(t, instance, instance.acmeSrv, acme)
	serveBudgetListener(t, instance, instance.insecureSrv, public)
	client := newTransitionClient(t, cfg, roots, signer)
	t.Run("sign", func(t *testing.T) {
		const name = "issued.example"
		der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: []string{name}}, transitionKey(t, false))
		require.NoError(t, err)
		digest := sha256.Sum256(der)
		claims := map[string]any{"cnf": map[string]string{"x5rt#S256": base64.RawURLEncoding.EncodeToString(digest[:])}}
		before := registry.SignatureCalls.Load()
		registry.Interrupt.Store("delivery")
		raw := client.post(t, "sign", name, claims, map[string]any{"csr": cyclePEM(der)}, 503)
		require.NotContains(t, string(raw), "BEGIN CERTIFICATE")
		var problem struct {
			ID string `json:"issuanceId"`
		}
		require.NoError(t, json.Unmarshal(raw, &problem))
		id, err := uuid.Parse(problem.ID)
		require.NoError(t, err)
		record, err := f.store.Issuance(id)
		require.NoError(t, err)
		require.Equal(t, registry.Digest(digest), record.Request.CSRHash)
		got, err := guard.Deliver(t.Context(), f.store, id, record.Request.Principal)
		require.NoError(t, err)
		require.NotEmpty(t, got.Leaf)
		require.Equal(t, int64(1), registry.SignatureCalls.Load()-before)
	})
	for _, tc := range []struct {
		cut        string
		state      registry.EffectState
		signatures int64
	}{
		{"reservation", registry.EffectReserved, 0},
		{"result", registry.EffectUncertain, 1},
		{"delivery", registry.EffectIssued, 1},
	} {
		t.Run(tc.cut, func(t *testing.T) {
			key := transitionKey(t, false)
			old := client.issueWithKey(t, "cut.example", key, uuid.Nil, http.StatusCreated)
			initial, err := f.store.ByLeaf(old.cert.Raw)
			require.NoError(t, err)
			before := registry.SignatureCalls.Load()
			registry.Interrupt.Store(tc.cut)
			body := client.successor(t, "renew", nil, holderToken(t, old, key, "/renew"), http.StatusServiceUnavailable)
			require.NotEqual(t, uuid.Nil, body.id)
			require.Equal(t, "", registry.Interrupt.Load())
			require.Equal(t, tc.signatures, registry.SignatureCalls.Load()-before)
			// Rebuild the identity from the holder's original request,
			// independently of the reference returned in the 503.
			raw, err := json.Marshal([]any{old.id, decision.Renew, registry.Digest{}, initial.Request.Principal})
			require.NoError(t, err)
			intent := sha256.Sum256(append([]byte("bigfoot/native/successor\x00"), raw...))
			record, err := f.store.ByIntent(registry.Native, intent, initial.Request.Principal)
			require.NoError(t, err)
			require.Equal(t, body.id, record.ID)
			_, err = f.store.ByIntent(registry.Native, intent, sha256.Sum256([]byte("foreign")))
			require.ErrorIs(t, err, registry.ErrMissing)
			status, err := guard.Observe(f.store, record.ID)
			require.NoError(t, err)
			require.Equal(t, tc.state, status.State)
			require.Equal(t, registry.DeliveryPending, status.Delivery)
			_, err = guard.Deliver(t.Context(), f.store, record.ID, sha256.Sum256([]byte("foreign")))
			require.ErrorIs(t, err, registry.ErrMissing)
			got, err := guard.Deliver(t.Context(), f.store, record.ID, initial.Request.Principal)
			if tc.state == registry.EffectIssued {
				require.NoError(t, err)
				proof, err := f.store.Receipt(record.ID)
				require.NoError(t, err)
				require.NotEmpty(t, got.Leaf)
				require.Equal(t, proof.Leaf, got.Leaf)
			} else {
				require.Error(t, err)
				require.Empty(t, got.Leaf)
			}
			client.successor(t, "renew", nil, holderToken(t, old, key, "/renew", map[string]any{"jti": uuid.NewString()}), http.StatusForbidden)
			require.Equal(t, tc.signatures, registry.SignatureCalls.Load()-before)
		})
	}
}

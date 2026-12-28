// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build bigfoot_ra_faults

package ca

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/racut"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
)

// Hold a request at the real signer's entry, after durable engagement and while
// its normal signer lock is held. No signer, store or HTTP response is replaced.
// The gate is request-local and only available in instrumented test binaries.
func TestRoutedIndependentOperations(t *testing.T) {
	for _, engine := range []registry.Engine{registry.Bolt, registry.BadgerV1, registry.BadgerV2} {
		t.Run(string(engine), func(t *testing.T) {
			exerciseIndependentOperations(t, engine)
		})
	}
}

func exerciseIndependentOperations(t *testing.T, engine registry.Engine) {
	t.Helper()
	cfg := budgetAuthorityConfig(t)
	cfg.AuthorityConfig.Template = &config.ASN1DN{}
	native, acme, public := budgetListener(t), budgetListener(t), budgetListener(t)
	cfg.Address, cfg.InsecureAddress = native.Addr().String(), public.Addr().String()
	cfg.CRL = &config.CRLConfig{Enabled: true, CacheDuration: &provisioner.Duration{Duration: time.Hour}}
	require.Equal(t, boundProvisioner, enableBoundOrders(t, cfg, acme))
	signer := transitionSigner(t, cfg)
	prov := cfg.AuthorityConfig.Provisioners[len(cfg.AuthorityConfig.Provisioners)-1].(*provisioner.JWK)
	prov.SignaturePolicy.AllowedProfiles = append(prov.SignaturePolicy.AllowedProfiles, "SLH-DSA-SHA2-128f")
	first := makeTransitionIssuer(t, "independent-ecdsa", cfg.InsecureAddress, false)
	third := newContinuityExternalIssuer(t, "SLH-DSA-SHA2-128f", "independent-slh", cfg.InsecureAddress, false)
	home := filepath.Join(t.TempDir(), "registry")
	site, err := registry.Begin(home, engine, first.source.Reference(), sha256.Sum256(first.cert.Raw))
	require.NoError(t, err)
	csr, err := first.source.CreateCSR(first.cert.RawSubject, first.cert.RawSubjectPublicKeyInfo)
	require.NoError(t, err)
	storeConfig, err := registry.Resume(home, site, csr, first.source.CheckPossession)
	require.NoError(t, err)
	f := issuerListenerFixture{home: home, config: storeConfig}
	guard := f.openTransition(t, cfg, nil)
	first.register(t, f.store)
	rights := decision.Rights{Issue: decision.Allow, Revoke: decision.Allow}
	f.transitionRights(t, []transitionIssuer{first}, first.spec.CRLScope, rights)
	third.register(t, f.store)
	f.transitionRights(t, []transitionIssuer{first, third.transitionIssuer}, third.spec.CRLScope, rights)
	instance, err := New(cfg, WithQuiet(true), WithLocalStoreInitialization(true), WithIssuerService(f.service))
	require.NoError(t, err)
	var armed atomic.Bool
	entered, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	var enteredAt atomic.Int64
	start := time.Now()
	handler := instance.srv.Handler
	instance.srv.Handler = http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method == http.MethodPost && strings.HasSuffix(req.URL.Path, "/sign") && armed.CompareAndSwap(true, false) {
			ctx := racut.With(req.Context(), func(point racut.Point) error {
				if point == racut.NativeSigning {
					enteredAt.Store(time.Since(start).Nanoseconds())
					close(entered)
					select {
					case <-release:
					case <-req.Context().Done():
						return req.Context().Err()
					}
				}
				return nil
			})
			req = req.WithContext(ctx)
		}
		handler.ServeHTTP(w, req)
	})
	roots := serveBudgetListener(t, instance, instance.srv, native)
	serveBudgetListener(t, instance, instance.acmeSrv, acme)
	serveBudgetListener(t, instance, instance.insecureSrv, public)
	client := newTransitionClient(t, cfg, roots, signer)
	issue := func(t *testing.T, selected transitionIssuer) observedLeaf {
		t.Helper()
		key := continuityExternalKey(t, selected.spec.Profile.Name)
		leaf := client.issueContinuityExternal(t, key, selected.spec.Path.Generation, http.StatusCreated)
		require.Equal(t, selected.cert.Raw, leaf.issuer.Raw)
		require.NoError(t, composite.CheckMixedIssuer(leaf.cert.Raw, selected.cert.Raw, continuityExternalLimits))
		leaf.receipt(t, f.store, selected)
		return leaf
	}
	victim := issue(t, first)
	armed.Store(true)
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		t.Run("held-slh", func(t *testing.T) { issue(t, third.transitionIssuer) })
	}()
	defer func() { unblock(); <-finished }()
	select {
	case <-entered:
	case <-finished:
		t.Fatal("SLH request ended before the signer entry barrier")
	case <-t.Context().Done():
		t.Fatal("signer entry was not reached")
	}
	heldIDs, _, err := f.store.Entries(registry.ByPublication(third.spec.CRLScope), 0, 2)
	require.NoError(t, err)
	require.Len(t, heldIDs, 1)
	engaged, err := guard.Observe(f.store, heldIDs[0])
	require.NoError(t, err)
	require.Equal(t, registry.EffectUncertain, engaged.State)
	require.NotEqual(t, registry.Digest{}, engaged.Commitment)
	require.Zero(t, engaged.Fingerprint)
	// An unknown generation remains refused while an unrelated signer is busy.
	client.issue(t, "foreign-generation.example", false, uuid.New(), http.StatusForbidden)
	independent := issue(t, first)
	ecdsaDone := time.Since(start)
	response := client.post(t, "revoke", victim.id.String(), map[string]any{}, map[string]any{
		"issuanceId": victim.id.String(), "serial": victim.cert.SerialNumber.String(), "passive": true, "reasonCode": 1,
	}, http.StatusOK)
	var revocation struct {
		Status    string `json:"status"`
		Published *bool  `json:"published"`
	}
	require.NoError(t, json.Unmarshal(response, &revocation))
	require.Equal(t, "ok", revocation.Status)
	require.NotNil(t, revocation.Published)
	require.False(t, *revocation.Published)
	revokeDone := time.Since(start)
	// Revocation is durable while publication remains explicitly separate.
	decision, err := f.store.Revocation(victim.id)
	require.NoError(t, err)
	require.Equal(t, 1, decision.Request.Reason)
	victimKey, err := identity.ParseSPKI(victim.cert.RawSubjectPublicKeyInfo)
	require.NoError(t, err)
	require.ErrorIs(t, f.store.CheckNonCAKey(victimKey), registry.ErrConflict)
	ecdsaResult, err := guard.Observe(f.store, independent.id)
	require.NoError(t, err)
	require.Equal(t, registry.EffectIssued, ecdsaResult.State)
	stillHeld, err := guard.Observe(f.store, heldIDs[0])
	require.NoError(t, err)
	require.Equal(t, engaged, stillHeld)
	releasedAt := time.Since(start)
	unblock()
	<-finished
	slhResult, err := guard.Observe(f.store, heldIDs[0])
	require.NoError(t, err)
	require.Equal(t, registry.EffectIssued, slhResult.State)
	require.Equal(t, engaged.Commitment, slhResult.Commitment)
	require.NotZero(t, slhResult.Fingerprint)
	require.False(t, slhResult.ResultObservedAt.Before(ecdsaResult.ResultObservedAt))
	require.Less(t, enteredAt.Load(), ecdsaDone.Nanoseconds())
	require.Less(t, revokeDone.Nanoseconds(), releasedAt.Nanoseconds())
	t.Logf("overlap engine=%s signer_entry_ns=%d ecdsa_done_ns=%d revoke_done_ns=%d release_ns=%d slh_done_ns=%d", engine, enteredAt.Load(), ecdsaDone.Nanoseconds(), revokeDone.Nanoseconds(), releasedAt.Nanoseconds(), time.Since(start).Nanoseconds())
	// Three observations per mode expose dispersion; these are complete HTTP
	// operation durations, not a throughput commitment or isolated crypto cost.
	for round := 0; round < 3; round++ {
		for _, parallel := range []bool{false, true} {
			label := fmt.Sprintf("measure-%d-%t", round, parallel)
			target := issue(t, first)
			durations := make([]time.Duration, 3)
			jobs := []func(*testing.T){
				func(t *testing.T) { issue(t, first) },
				func(t *testing.T) { issue(t, third.transitionIssuer) },
				func(t *testing.T) { client.revoke(t, target) },
			}
			var workers sync.WaitGroup
			begin := time.Now()
			for i, job := range jobs {
				workers.Add(1)
				run := func() {
					defer workers.Done()
					at := time.Now()
					t.Run(fmt.Sprintf("%s-operation-%d", label, i), job)
					durations[i] = time.Since(at)
				}
				if parallel {
					go run()
				} else {
					run()
				}
			}
			workers.Wait()
			t.Logf("measure engine=%s round=%d parallel=%t ecdsa_ns=%d slh_ns=%d revoke_ns=%d wall_ns=%d", engine, round, parallel, durations[0].Nanoseconds(), durations[1].Nanoseconds(), durations[2].Nanoseconds(), time.Since(begin).Nanoseconds())
		}
	}
}

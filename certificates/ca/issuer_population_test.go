// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/issuers"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func TestIssuerPopulationMigration(t *testing.T) {
	cfg := budgetAuthorityConfig(t)
	native, acme, public := budgetListener(t), budgetListener(t), budgetListener(t)
	cfg.Address, cfg.InsecureAddress = native.Addr().String(), public.Addr().String()
	cfg.CRL = &config.CRLConfig{Enabled: true, CacheDuration: &provisioner.Duration{Duration: time.Hour}}
	require.Equal(t, boundProvisioner, enableBoundOrders(t, cfg, acme))
	signer := transitionSigner(t, cfg)
	first := makeTransitionIssuer(t, "population-one", cfg.InsecureAddress, false)
	third := makeTransitionIssuer(t, "population-three", cfg.InsecureAddress, true)
	for _, e := range []transitionIssuer{first, third} {
		path := filepath.Join(t.TempDir(), "root.pem")
		require.NoError(t, os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: e.parent.Raw}), 0600))
		cfg.Root = append(cfg.Root, path)
	}
	f := transitionSite(t, first)
	f.openTransition(t, cfg, nil)
	first.register(t, f.store)
	principal := func(subject string) registry.Digest {
		data, err := json.Marshal([]any{transitionID, subject})
		require.NoError(t, err)
		return sha256.Sum256(append([]byte("bigfoot/native/principal\x00"), data...))
	}
	mask, ok := decision.ExtendedUsages([]x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth})
	require.True(t, ok)
	install := func(migrated, pqSubject bool, publish registry.Digest) (authority.IssuerCandidate, authority.RevisionPermit) {
		t.Helper()
		generations := []transitionIssuer{first}
		targetA := first.spec.Path.Generation
		if migrated {
			generations = append(generations, third)
			targetA = third.spec.Path.Generation
		}
		spec := registry.RevisionSpec{Bindings: []registry.IssuerBinding{
			{Protocol: registry.Native, Provisioner: transitionID, Fixed: first.spec.Path.Generation},
			{Protocol: registry.Native, Provisioner: transitionID, Fixed: targetA, Population: "A", Principals: []registry.Digest{principal("a.example")}},
			{Protocol: registry.Native, Provisioner: transitionID, Fixed: first.spec.Path.Generation, Population: "B", Principals: []registry.Digest{principal("b.example")}},
			{Protocol: registry.ACME, Provisioner: boundProvisioner, Fixed: first.spec.Path.Generation},
		}}
		var sources []issuers.Source
		for _, e := range generations {
			spec.Issuers = append(spec.Issuers, e.spec)
			sources = append(sources, e.source)
		}
		rules := listenerRules(spec.Issuers)
		for _, e := range generations {
			for _, population := range []string{"A", "B"} {
				for _, subject := range []decision.Algorithm{first.spec.Profile, third.spec.Profile} {
					wanted := first.spec.Profile
					if population == "A" && pqSubject {
						wanted = third.spec.Profile
					}
					target := first.spec.Path.Generation
					if population == "A" {
						target = targetA
					}
					issue := decision.Deny
					if e.spec.Path.Generation == target && subject == wanted {
						issue = decision.Allow
					}
					scope := decision.Scope{Generation: e.spec.Path.Generation, Signer: e.spec.Profile,
						Protocol: decision.Native, Provisioner: transitionID, Population: population,
						Subject: decision.Profile{Algorithm: subject, Usage: x509.KeyUsageDigitalSignature, Extended: mask}}
					rules.Certificates = append(rules.Certificates, decision.Policy{Scope: scope,
						Global: decision.Rights{Issue: issue, Renew: decision.Allow, Rekey: decision.Allow}, CertificateSigning: decision.Permitted})
					rules.Revocation = append(rules.Revocation, authority.RevocationGrant{Token: true,
						Policy: decision.Policy{Scope: scope, Global: decision.Rights{Revoke: decision.Allow}}})
				}
			}
		}
		return f.changeListener(t, spec, rules, sources, publish)
	}
	initial, _ := install(false, false, first.spec.CRLScope)
	head, err := f.store.CurrentRevision()
	require.NoError(t, err)
	original := registry.Assignment{Authority: f.store.AuthorityID(), Epoch: f.store.Epoch(), Revision: head, Path: first.spec.Path, Policy: initial.Activation.Policy}
	instance, err := New(cfg, WithQuiet(true), WithLocalStoreInitialization(true), WithIssuerService(f.service))
	require.NoError(t, err)
	roots := serveBudgetListener(t, instance, instance.srv, native)
	serveBudgetListener(t, instance, instance.acmeSrv, acme)
	serveBudgetListener(t, instance, instance.insecureSrv, public)
	client := newTransitionClient(t, cfg, roots, signer)
	keyA, keyB := transitionKey(t, false), transitionKey(t, false)
	a1 := client.issueWithKey(t, "a.example", keyA, uuid.Nil, http.StatusCreated)
	b1 := client.issueWithKey(t, "b.example", keyB, uuid.Nil, http.StatusCreated)
	client.issue(t, "unassigned.example", false, uuid.Nil, http.StatusForbidden)
	for _, leaf := range []observedLeaf{a1, b1} {
		leaf.receipt(t, f.store, first)
	}
	order := newBoundOrder(t, instance)
	order.check(t, instance, original)
	// A named authenticated binding cannot borrow the fallback population's
	// rights, even when that fallback alone permits the exact same request.
	initialProposal, err := f.store.LoadProposal(initial.Activation.Candidate)
	require.NoError(t, err)
	inverse := initial.Policies
	inverse.Certificates = append([]decision.Policy{}, inverse.Certificates...)
	inverse.Revocation = append([]authority.RevocationGrant{}, inverse.Revocation...)
	fallback := inverse.Certificates[0]
	fallback.Scope.Population = "all"
	fallback.Global = decision.Rights{Issue: decision.Allow}
	inverse.Certificates = append(inverse.Certificates, fallback)
	inverse.Revocation = append(inverse.Revocation, authority.RevocationGrant{Token: true,
		Policy: decision.Policy{Scope: fallback.Scope, Global: decision.Rights{Revoke: decision.Allow}}})
	for i := range inverse.Certificates {
		if inverse.Certificates[i].Scope.Population == "A" {
			inverse.Certificates[i].Global.Issue = decision.Deny
		}
	}
	f.changeListener(t, initialProposal.Spec, inverse, []issuers.Source{first.source}, registry.Digest{})
	client.issue(t, "a.example", false, uuid.Nil, http.StatusForbidden)
	unassigned := client.issue(t, "unassigned.example", false, uuid.Nil, http.StatusCreated)
	r, err := f.store.Issuance(unassigned.id)
	require.NoError(t, err)
	require.Equal(t, "all", r.Request.Assignment.EffectivePopulation())
	client.revoke(t, unassigned)
	require.NoError(t, instance.auth.ScopedLists().Publish(t.Context(), first.spec.CRLScope))
	install(false, false, registry.Digest{})
	third.register(t, f.store)
	install(true, false, third.spec.CRLScope)
	a3 := client.issue(t, "a.example", false, uuid.Nil, http.StatusCreated)
	b2 := client.issue(t, "b.example", false, uuid.Nil, http.StatusCreated)
	a3.receipt(t, f.store, third)
	b2.receipt(t, f.store, first)
	client.issue(t, "b.example", true, uuid.Nil, http.StatusForbidden)
	client.issue(t, "b.example", false, third.spec.Path.Generation, http.StatusForbidden)
	order.check(t, instance, original)
	renewed := client.holder(t, a1, keyA).successor(t, "renew", []byte(`{}`), nil, http.StatusCreated)
	renewed.receipt(t, f.store, first)
	rekeyed := client.holder(t, b1, keyB).successor(t, "rekey", successorBody(t, transitionKey(t, false)), nil, http.StatusCreated)
	rekeyed.receipt(t, f.store, first)
	final, permit := install(true, true, registry.Digest{})
	client.issue(t, "a.example", false, uuid.Nil, http.StatusForbidden)
	aPQ := client.issue(t, "a.example", true, uuid.Nil, http.StatusCreated)
	aPQ.receipt(t, f.store, third)
	client.issue(t, "b.example", false, uuid.Nil, http.StatusCreated).receipt(t, f.store, first)
	for _, item := range []struct {
		leaf       observedLeaf
		population string
	}{{a1, "A"}, {a3, "A"}, {aPQ, "A"}, {renewed, "A"}, {b1, "B"}, {b2, "B"}, {rekeyed, "B"}} {
		r, err := f.store.Issuance(item.leaf.id)
		require.NoError(t, err)
		require.Equal(t, item.population, r.Request.Assignment.Population)
	}
	require.NoError(t, instance.Stop())
	client.http.CloseIdleConnections()
	require.NoError(t, f.service.Runtime().Close())
	require.NoError(t, f.store.Close())
	f.openTransition(t, cfg, nil)
	current, err := f.store.CurrentRevision()
	require.NoError(t, err)
	final.Activation.Expected = current
	final.Keys = listenerCatalog(t, f.store, []registry.IssuerSpec{first.spec, third.spec}, []issuers.Source{first.source, third.source})
	permit.Expected, permit.Action = current, authority.ReopenRevision
	_, err = f.service.Runtime().Reopen(t.Context(), permit, final)
	require.NoError(t, err)
	resumed, err := New(cfg, WithQuiet(true), WithIssuerService(f.service))
	require.NoError(t, err)
	serveBudgetListener(t, resumed, resumed.srv, reuseListener(t, cfg.Address))
	serveBudgetListener(t, resumed, resumed.acmeSrv, reuseListener(t, cfg.ACMEAddress))
	serveBudgetListener(t, resumed, resumed.insecureSrv, reuseListener(t, cfg.InsecureAddress))
	order.reopen(t, resumed, original)
	client.revoke(t, a1)
	client.revoke(t, b1)
	client.revoke(t, a3)
	for _, leaf := range []observedLeaf{a1, b1, a3} {
		_, err := f.store.Revocation(leaf.id)
		require.NoError(t, err)
	}
}

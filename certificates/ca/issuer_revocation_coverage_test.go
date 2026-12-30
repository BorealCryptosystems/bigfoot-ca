// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"net/http"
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

func TestIssuerRevocationCoverage(t *testing.T) {
	cfg := budgetAuthorityConfig(t)
	native, public := budgetListener(t), budgetListener(t)
	cfg.Address, cfg.InsecureAddress = native.Addr().String(), public.Addr().String()
	cfg.CRL = &config.CRLConfig{Enabled: true, CacheDuration: &provisioner.Duration{Duration: time.Hour}}
	signer := transitionSigner(t, cfg)
	first := makeTransitionIssuer(t, "coverage-one", cfg.InsecureAddress, false)
	f := transitionSite(t, first)
	f.openTransition(t, cfg, nil)
	first.register(t, f.store)
	f.transition(t, []transitionIssuer{first}, first.spec.CRLScope)
	instance, err := New(cfg, WithQuiet(true), WithLocalStoreInitialization(true), WithIssuerService(f.service))
	require.NoError(t, err)
	roots := serveBudgetListener(t, instance, instance.srv, native)
	serveBudgetListener(t, instance, instance.insecureSrv, public)
	client := newTransitionClient(t, cfg, roots, signer)
	leaf := client.issue(t, "coverage.example", false, uuid.Nil, http.StatusCreated)
	leaf.receipt(t, f.store, first)
	third := makeTransitionIssuer(t, "coverage-three", cfg.InsecureAddress, true)
	third.register(t, f.store)
	active, _ := f.transition(t, []transitionIssuer{first, third}, third.spec.CRLScope)
	proposal, err := f.store.LoadProposal(active.Activation.Candidate)
	require.NoError(t, err)
	// Remove issuance and the last recording permission for the old issuer,
	// while preserving the independent CRL publication permission.
	spec := proposal.Spec
	spec.Issuers[0].State = decision.RevocationOnly
	for i := range spec.Bindings {
		spec.Bindings[i].Allowed = nil
		spec.Bindings[i].Default = uuid.Nil
		spec.Bindings[i].Fixed = third.spec.Path.Generation
	}
	rules := active.Policies
	rules.Certificates = nil
	rules.Revocation = nil
	for _, row := range active.Policies.Certificates {
		if row.Scope.Generation == third.spec.Path.Generation {
			rules.Certificates = append(rules.Certificates, row)
		}
	}
	for _, row := range active.Policies.Revocation {
		if row.Policy.Scope.Generation == third.spec.Path.Generation {
			rules.Revocation = append(rules.Revocation, row)
		}
	}
	sources := []issuers.Source{first.source, third.source}
	bad, permit := f.prepareListener(t, spec, rules, sources)
	permit.Action = authority.InspectRevision
	runtime := f.service.Runtime()
	var missing *registry.RevocationCoverageError
	require.ErrorAs(t, runtime.Validate(t.Context(), permit, bad), &missing)
	require.Len(t, missing.Losses, 1)
	require.Equal(t, first.spec.Path.Generation, uuid.UUID(missing.Losses[0].Scope.Generation))
	require.Equal(t, "open-historical-obligation", missing.Losses[0].Reason)
	permit.Action = authority.ChangeRevision
	_, err = runtime.Activate(t.Context(), permit, bad)
	require.ErrorAs(t, err, &missing)
	head, err := f.store.CurrentRevision()
	require.NoError(t, err)
	require.Equal(t, active.Activation.Candidate, head.Candidate)
	// The refused candidate cannot destroy the old authorization.
	client.revoke(t, leaf)
	_, err = f.store.Revocation(leaf.id)
	require.NoError(t, err)
	require.NoError(t, instance.auth.ScopedLists().Publish(t.Context(), first.spec.CRLScope))
	// The only historical obligation is now terminal. No permission is
	// fabricated: the candidate can withdraw it after revocation.
	_, err = runtime.Activate(t.Context(), permit, bad)
	require.NoError(t, err)

	// An ECDSA subject under the ML-DSA issuer needs its own exact grant
	// before the first certificate exists.
	rules = bad.Policies
	row := rules.Certificates[0]
	row.Scope.Subject.Algorithm = first.spec.Profile
	rules.Certificates = append(append([]decision.Policy{}, rules.Certificates...), row)
	mixed, mp := f.prepareListener(t, spec, rules, sources)
	mp.Action = authority.InspectRevision
	require.ErrorAs(t, runtime.Validate(t.Context(), mp, mixed), &missing)
	require.Len(t, missing.Losses, 1)
	require.Equal(t, "newly-issuable-subject", missing.Losses[0].Reason)
	require.Equal(t, first.spec.Profile, missing.Losses[0].Scope.Subject.Algorithm)
	require.Equal(t, third.spec.Profile, missing.Losses[0].Scope.Signer)
	grant := authority.RevocationGrant{Token: true, Policy: decision.Policy{
		Scope: row.Scope, Global: decision.Rights{Revoke: decision.Allow},
	}}
	rules.Revocation = append(append([]authority.RevocationGrant{}, rules.Revocation...), grant)
	f.changeListener(t, spec, rules, sources, registry.Digest{})
	mixedLeaf := client.issue(t, "mixed.example", false, uuid.Nil, http.StatusCreated)
	mixedLeaf.receipt(t, f.store, third)
	client.revoke(t, mixedLeaf)
	require.NoError(t, instance.auth.ScopedLists().Publish(t.Context(), third.spec.CRLScope))
	mixedLeaf.check(t, client, third, first, true, first.spec.Profile)
}

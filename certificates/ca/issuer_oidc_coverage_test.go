// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/x509"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/issuers"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/stretchr/testify/require"
)

// This is offline policy admission with real stores and keys, not OIDC token
// interoperability. No discovery server, identity provider or credential is used.
func TestIssuerOIDCCoverage(t *testing.T) {
	cfg := budgetAuthorityConfig(t)
	native, public := budgetListener(t), budgetListener(t)
	cfg.Address, cfg.InsecureAddress = native.Addr().String(), public.Addr().String()
	cfg.CRL = &config.CRLConfig{Enabled: true}
	p := &provisioner.OIDC{Type: "OIDC", Name: "users", ClientID: "users"}
	cfg.AuthorityConfig.Provisioners = append(cfg.AuthorityConfig.Provisioners, p)
	issuer := makeTransitionIssuer(t, "oidc", cfg.InsecureAddress, false)
	f := transitionSite(t, issuer)
	guard := f.openTransition(t, cfg, nil)
	issuer.register(t, f.store)
	spec := registry.RevisionSpec{Issuers: []registry.IssuerSpec{issuer.spec}, Bindings: []registry.IssuerBinding{
		{Protocol: registry.Native, Provisioner: p.GetID(), Fixed: issuer.spec.Path.Generation},
	}}
	scope := decision.Scope{Generation: issuer.spec.Path.Generation, Signer: issuer.spec.Profile,
		Protocol: decision.Native, Provisioner: p.GetID(), Population: "all",
		Subject: decision.Profile{Algorithm: issuer.spec.Profile, Usage: x509.KeyUsageDigitalSignature}}
	rules := listenerRules(spec.Issuers)
	rules.Certificates = []decision.Policy{{Scope: scope, Global: decision.Rights{Issue: decision.Allow}, CertificateSigning: decision.Permitted}}
	rules.Revocation = []authority.RevocationGrant{{Token: true, Policy: decision.Policy{Scope: scope, Global: decision.Rights{Revoke: decision.Allow}}}}
	sources := []issuers.Source{issuer.source}
	refuse := func() {
		t.Helper()
		candidate, permit := f.prepareListener(t, spec, rules, sources)
		for _, action := range []authority.RevisionAction{authority.InspectRevision, authority.PublishCandidate, authority.ChangeRevision} {
			permit.Action = action
			var err error
			switch action {
			case authority.InspectRevision:
				err = f.service.Runtime().Validate(t.Context(), permit, candidate)
			case authority.PublishCandidate:
				err = f.service.Runtime().Prepublish(t.Context(), permit, candidate, issuer.spec.CRLScope)
			case authority.ChangeRevision:
				_, err = f.service.Runtime().Activate(t.Context(), permit, candidate)
			}
			var coverage *registry.RevocationCoverageError
			require.ErrorAs(t, err, &coverage)
			require.Equal(t, "oidc-requires-certificate-holder-revocation", coverage.Losses[0].Reason)
		}
	}
	refuse()
	rules.Revocation[0].Self = true
	accepted, permit := f.changeListener(t, spec, rules, sources, issuer.spec.CRLScope)
	head, err := f.store.CurrentRevision()
	require.NoError(t, err)
	rules.Revocation = append([]authority.RevocationGrant(nil), rules.Revocation...)
	rules.Revocation[0].Self = false
	refuse()
	unchanged, err := f.store.CurrentRevision()
	require.NoError(t, err)
	require.Equal(t, head, unchanged)

	// Reopening binds the same offline adapter constraint before any service runs.
	require.NoError(t, f.service.Runtime().Close())
	reopened, err := NewIssuerService(cfg, f.store, guard, time.Hour)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, reopened.Runtime().Close()) })
	accepted.Keys = listenerCatalog(t, f.store, spec.Issuers, sources)
	accepted.Activation.Expected = head
	permit.Expected, permit.Action = head, authority.ReopenRevision
	_, err = reopened.Runtime().Reopen(t.Context(), permit, accepted)
	require.NoError(t, err)
}

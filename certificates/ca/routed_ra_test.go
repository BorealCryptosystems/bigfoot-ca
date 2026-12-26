// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/x509"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/issuers"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
)

func TestRoutedRA(t *testing.T) { runRA(t, "bbolt", true) }

type raSite struct {
	issuerListenerFixture
	first, third transitionIssuer
	installed    authority.IssuerCandidate
	permit       authority.RevisionPermit
}

func (f *raSite) install(t *testing.T, rotate bool) {
	t.Helper()
	active := []transitionIssuer{f.first}
	if rotate {
		f.third.register(t, f.store)
		f.first.spec.State = decision.RevocationOnly
		active = []transitionIssuer{f.first, f.third}
	}
	last := active[len(active)-1]
	spec := registry.RevisionSpec{Bindings: []registry.IssuerBinding{{Protocol: registry.RA, Provisioner: "ra-test", Fixed: last.spec.Path.Generation}}}
	var sources []issuers.Source
	for _, v := range active {
		spec.Issuers = append(spec.Issuers, v.spec)
		sources = append(sources, v.source)
	}
	rules := listenerRules(spec.Issuers)
	mask, ok := decision.ExtendedUsages([]x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth})
	require.True(t, ok)
	for _, v := range active {
		scope := decision.Scope{Generation: v.spec.Path.Generation, Signer: v.spec.Profile, Protocol: decision.Native, Provisioner: "ra-test", Population: "all", Subject: decision.Profile{Algorithm: v.spec.Profile, Usage: x509.KeyUsageDigitalSignature, Extended: mask}}
		if v.spec.State == decision.Active {
			rules.Certificates = append(rules.Certificates, decision.Policy{Scope: scope, Global: decision.Rights{Issue: decision.Allow}, CertificateSigning: decision.Permitted})
		}
		revoke := decision.Policy{Scope: scope, Global: decision.Rights{Revoke: decision.Allow, Issue: decision.Deny}}
		rules.Revocation = append(rules.Revocation, authority.RevocationGrant{Policy: revoke, Token: true})
	}
	f.installed, f.permit = f.changeListener(t, spec, rules, sources, last.spec.CRLScope)
}

func (f *raSite) restart(t *testing.T, cfg *config.Config, repair bool) {
	t.Helper()
	require.NoError(t, f.service.Runtime().Close())
	f.closeTransition()
	f.openTransition(t, cfg, nil)
	current, err := f.store.CurrentRevision()
	require.NoError(t, err)
	require.Equal(t, f.installed.Activation.Candidate, current.Candidate)
	f.installed.Activation.Expected = current
	specs := []registry.IssuerSpec{f.first.spec}
	sources := []issuers.Source{f.first.source}
	if f.first.spec.State == decision.RevocationOnly {
		specs = append(specs, f.third.spec)
		sources = append(sources, f.third.source)
	}
	f.installed.Keys = listenerCatalog(t, f.store, specs, sources)
	f.permit.Expected = current
	f.permit.Action = authority.ReopenRevision
	_, err = f.service.Runtime().Reopen(t.Context(), f.permit, f.installed)
	if repair {
		require.ErrorIs(t, err, registry.ErrConflict)
		f.permit.Action = authority.RepairPublication
		require.NoError(t, f.service.Runtime().Repair(t.Context(), f.permit, f.installed))
		f.permit.Action = authority.ReopenRevision
		_, err = f.service.Runtime().Reopen(t.Context(), f.permit, f.installed)
	}
	require.NoError(t, err)
}

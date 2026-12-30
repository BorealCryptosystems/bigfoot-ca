// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/issuers"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
	"github.com/stretchr/testify/require"
)

// Two independent runtime catalogs share an actual local NoSQL registry.
// SQL process coordination has its own PostgreSQL/MySQL tests; this test
// exercises the runtime handoff and local approval boundary, not SQL fencing.
func TestIssuerCommittedAdoption(t *testing.T) {
	cfg := budgetAuthorityConfig(t)
	public := budgetListener(t)
	cfg.InsecureAddress = public.Addr().String()
	f := activateIssuerListener(t, cfg, "")
	head, err := f.store.CurrentRevision()
	require.NoError(t, err)
	proposal, err := f.store.LoadProposal(head.Candidate)
	require.NoError(t, err)
	rules, err := storedIssuerPolicies(f.store, head.Candidate, time.Now())
	require.NoError(t, err)
	second, err := NewIssuerService(cfg, f.store, f.guard, time.Hour)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, second.Runtime().Close()) })
	catalog := listenerCatalog(t, f.store, proposal.Spec.Issuers, []issuers.Source{f.source})
	active := authority.IssuerCandidate{Keys: catalog, Policies: rules, Activation: registry.Activation{
		Candidate: head.Candidate, Expected: head, Epoch: proposal.Epoch, Authority: proposal.Authority,
		Policy: proposal.Policy, Approval: proposal.Approval, OtherRoles: []identity.PublicKey{},
	}}
	permit := authority.RevisionPermit{Action: authority.ReopenRevision, Candidate: head.Candidate,
		Expected: head, Epoch: proposal.Epoch, Approval: proposal.Approval}
	_, err = second.Runtime().Reopen(t.Context(), permit, active)
	require.NoError(t, err)
	management, err := second.Runtime().EnableAdministration([]authority.IssuerAdminGrant{{
		Authority: proposal.Authority, AdminAuthority: "admin-db", AdminID: "operator", LoginProvisioner: "local", Read: true,
	}})
	require.NoError(t, err)
	candidate, change := f.prepareListener(t, proposal.Spec, rules, []issuers.Source{f.source})
	local := candidate
	local.Keys = listenerCatalog(t, f.store, proposal.Spec.Issuers, []issuers.Source{f.source})
	require.NoError(t, management.Stage(local))
	before, err := f.store.CRLStatus(f.ref)
	require.NoError(t, err)
	change.Action = authority.ChangeRevision
	committed, err := f.service.Runtime().Activate(t.Context(), change, candidate)
	require.NoError(t, err)
	_, err = second.Runtime().Current()
	require.ErrorIs(t, err, registry.ErrConflict)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = management.AdoptCommitted(ctx)
	require.ErrorIs(t, err, context.Canceled)
	_, err = second.Runtime().Current()
	require.ErrorIs(t, err, registry.ErrConflict)
	adopted, err := management.AdoptCommitted(t.Context())
	require.NoError(t, err)
	require.Equal(t, committed.Revision, adopted.Revision)
	current, err := second.Runtime().Current()
	require.NoError(t, err)
	require.Equal(t, committed.Revision, current.Revision)
	again, err := management.AdoptCommitted(t.Context())
	require.NoError(t, err)
	require.Equal(t, committed.Revision, again.Revision)
	after, err := f.store.CRLStatus(f.ref)
	require.NoError(t, err)
	require.Equal(t, before, after, "adoption must not reserve or publish a CRL")
	actual, err := f.store.CurrentRevision()
	require.NoError(t, err)
	require.Equal(t, committed.Revision, actual, "adoption must not activate again")

	// A later SQL decision alone cannot supply this process's next catalog.
	next, nextPermit := f.prepareListener(t, proposal.Spec, rules, []issuers.Source{f.source})
	nextPermit.Action = authority.ChangeRevision
	_, err = f.service.Runtime().Activate(t.Context(), nextPermit, next)
	require.NoError(t, err)
	_, err = management.AdoptCommitted(t.Context())
	require.ErrorIs(t, err, registry.ErrMissing)
	_, err = second.Runtime().Current()
	require.ErrorIs(t, err, registry.ErrConflict)
}

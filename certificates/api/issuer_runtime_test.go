// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"crypto/sha256"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/issuers"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
)

type runtimeFixture struct {
	dir   string
	cfg   registry.Config
	s     *registry.Store
	g     *registry.Guard
	r     *authority.IssuerRuntime
	keys  []scopedKey
	paths []registry.Path
	refs  []registry.Digest
	urls  []string
}

func newRuntimeFixture(t *testing.T, keys []scopedKey, urls []string) *runtimeFixture {
	t.Helper()
	f := &runtimeFixture{keys: keys, urls: urls}
	f.dir, f.cfg, f.s = scopedStore(t, keys[0])
	t.Cleanup(func() { require.NoError(t, f.r.Close()); require.NoError(t, f.s.Close()) })
	for i, k := range keys {
		p := scopedPath(t, f.s, k)
		f.paths = append(f.paths, p)
		ref, err := f.s.RegisterCRLScope(registry.CRLScope{Owner: p, IDP: urls[i]})
		require.NoError(t, err)
		f.refs = append(f.refs, ref)
	}
	f.start(t)
	return f
}

func (f *runtimeFixture) start(t *testing.T) {
	t.Helper()
	var err error
	f.g, err = registry.NewGuard([]*registry.Store{f.s}, 300*time.Second, 64)
	require.NoError(t, err)
	f.r, err = authority.NewIssuerRuntime(f.s, f.g, time.Hour, LocalCRLReader)
	require.NoError(t, err)
}

func (f *runtimeFixture) catalog(t *testing.T, n int) *issuers.Catalog {
	t.Helper()
	var handles []*issuers.Handle
	for i := range n {
		h, err := issuers.Open(f.s, f.paths[i], f.keys[i].source, time.Now())
		require.NoError(t, err)
		handles = append(handles, h)
	}
	c, err := issuers.NewCatalog(handles, []identity.PublicKey{}, 16)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, c.Close()) })
	return c
}

func (f *runtimeFixture) propose(t *testing.T, states []decision.IssuerState, edit func(*registry.RevisionSpec, *authority.IssuerPolicies)) authority.IssuerCandidate {
	t.Helper()
	head, err := f.s.CurrentRevision()
	require.NoError(t, err)
	q := registry.Proposal{Expected: head.Number, Previous: head.Candidate, Authority: f.s.AuthorityID(), Epoch: f.s.Epoch(),
		Approval: sha256.Sum256([]byte(uuid.NewString())), Participants: []uuid.UUID{f.cfg.Site.Domain}}
	rows := authority.IssuerPolicies{LifetimeSeconds: 3600}
	for i, state := range states {
		v := registry.IssuerSpec{Path: f.paths[i], Profile: f.keys[i].alg, KeyRef: f.keys[i].source.Reference(), State: state, CRLScope: f.refs[i]}
		q.Spec.Issuers = append(q.Spec.Issuers, v)
		rule := scopedRule(v.Path, f.keys[i], v.CRLScope)
		rule.Policy.Issuer.PublishCRL = decision.Allow
		rows.Publication = append(rows.Publication, rule)
	}
	if edit != nil {
		edit(&q.Spec, &rows)
	}
	q.Policy, err = rows.Digest(time.Now())
	require.NoError(t, err)
	ref, err := f.s.PrepareRevision(q, time.Now())
	require.NoError(t, err)
	return authority.IssuerCandidate{Keys: f.catalog(t, len(states)), Policies: rows,
		Activation: registry.Activation{Candidate: ref, Expected: head, Epoch: q.Epoch, Authority: q.Authority, Approval: q.Approval, Policy: q.Policy, OtherRoles: []identity.PublicKey{}}}
}

func permit(c authority.IssuerCandidate, action authority.RevisionAction) authority.RevisionPermit {
	a := c.Activation
	return authority.RevisionPermit{Action: action, Candidate: a.Candidate, Expected: a.Expected, Epoch: a.Epoch, Approval: a.Approval}
}

func (f *runtimeFixture) restart(t *testing.T, c authority.IssuerCandidate) authority.IssuerCandidate {
	t.Helper()
	require.NoError(t, f.r.Close())
	require.NoError(t, f.s.Close())
	var err error
	f.s, err = registry.Open(f.dir, f.cfg)
	require.NoError(t, err)
	f.start(t)
	c.Keys = f.catalog(t, len(c.Policies.Publication))
	c.Activation.Expected, err = f.s.CurrentRevision()
	require.NoError(t, err)
	return c
}

func TestIssuerRuntimeSwitch(t *testing.T) {
	f := newRuntimeFixture(t, []scopedKey{newScopedKey(t, "first"), newScopedKey(t, "third")}, []string{"http://issuer.test/crl", "https://issuer.test/crl/new"})
	ctx := t.Context()
	old := f.propose(t, []decision.IssuerState{decision.Active}, nil)
	require.Error(t, f.r.Validate(ctx, permit(old, authority.InspectRevision), old))
	require.NoError(t, f.r.Prepublish(ctx, permit(old, authority.PublishCandidate), old, f.refs[0]))
	require.NoError(t, f.r.Validate(ctx, permit(old, authority.InspectRevision), old))
	_, err := f.r.Current()
	require.ErrorIs(t, err, registry.ErrMissing)
	_, err = f.r.Activate(ctx, permit(old, authority.InspectRevision), old)
	require.ErrorIs(t, err, registry.ErrConflict)
	first, err := f.r.Activate(ctx, permit(old, authority.ChangeRevision), old)
	require.NoError(t, err)
	require.Equal(t, old.Activation.Candidate, first.Revision.Candidate)
	_, err = f.r.Activate(ctx, permit(old, authority.ChangeRevision), old)
	require.ErrorIs(t, err, registry.ErrConflict)
	denied := f.propose(t, []decision.IssuerState{decision.RevocationOnly, decision.Active}, func(_ *registry.RevisionSpec, p *authority.IssuerPolicies) {
		p.Publication[0].Policy.Global.PublishCRL = decision.Deny
	})
	_, err = f.r.Activate(ctx, permit(denied, authority.ChangeRevision), denied)
	require.ErrorIs(t, err, registry.ErrConflict)
	next := f.propose(t, []decision.IssuerState{decision.RevocationOnly, decision.Active}, func(_ *registry.RevisionSpec, p *authority.IssuerPolicies) {
		row := &p.Publication[0].Policy
		row.CRLSigning = decision.ByException
		row.Exception = &decision.Exception{Scope: row.Scope, Approved: true, Operation: decision.PublishCRL,
			Owner: "operator", Reason: "maintain historical population", RiskReference: "approved", ReviewAt: time.Now().UTC().Add(-time.Hour)}
	})
	_, err = f.r.Activate(ctx, permit(next, authority.ChangeRevision), next)
	require.Error(t, err)
	unchanged, err := f.r.Current()
	require.NoError(t, err)
	require.Equal(t, first, unchanged)

	require.NoError(t, f.r.Prepublish(ctx, permit(next, authority.PublishCandidate), next, f.refs[1]))
	require.Error(t, f.r.Prepublish(ctx, permit(next, authority.PublishCandidate), next, f.refs[0]))
	require.NoError(t, f.r.Validate(ctx, permit(next, authority.InspectRevision), next))
	switched, err := f.r.Activate(ctx, permit(next, authority.ChangeRevision), next)
	require.NoError(t, err)
	require.Equal(t, first.Revision.Number+1, switched.Revision.Number)
	require.Len(t, switched.Reviews, 1)
	require.Equal(t, f.paths[0].Generation, switched.Reviews[0].Generation)
	_, err = f.r.Activate(ctx, permit(denied, authority.ChangeRevision), denied)
	require.ErrorIs(t, err, registry.ErrConflict)
	next = f.restart(t, next)
	bad := permit(next, authority.ReopenRevision)
	bad.Approval = old.Activation.Approval
	_, err = f.r.Reopen(ctx, bad, next)
	require.ErrorIs(t, err, registry.ErrConflict)
	_, err = f.r.Current()
	require.ErrorIs(t, err, registry.ErrMissing)
	resumed, err := f.r.Reopen(ctx, permit(next, authority.ReopenRevision), next)
	require.NoError(t, err)
	require.Equal(t, switched, resumed)
}

func TestIssuerRuntimeReader(t *testing.T) {
	raw := "http://issuer.test/crl"
	reader, err := LocalCRLReader(&authority.ScopedLists{}, []string{raw})
	require.NoError(t, err)
	_, err = reader(t.Context(), raw+"/other")
	require.ErrorIs(t, err, registry.ErrInvalid)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = reader(ctx, raw)
	require.ErrorIs(t, err, context.Canceled)
	for _, code := range []int{301, 302, 303, 307, 308, 404, 500} {
		w := &listReadback{header: make(http.Header)}
		w.header.Set("Content-Type", "application/pkix-crl")
		w.WriteHeader(code)
		_, err = w.Write([]byte{1})
		require.Error(t, err)
		_, err = w.result()
		require.Error(t, err)
	}
	w := &listReadback{header: make(http.Header)}
	_, err = w.Write(make([]byte, composite.MaxCompositeCRLDERBytes+1))
	require.Error(t, err)
	require.Nil(t, w.der)
}

func TestIssuerRuntimeRepair(t *testing.T) {
	f := newRuntimeFixture(t, []scopedKey{newScopedKey(t, "first")}, []string{"http://issuer.test/crl"})
	require.NoError(t, f.r.Close())
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	r, err := authority.NewIssuerRuntime(f.s, f.g, time.Hour, func(x *authority.ScopedLists, urls []string) (authority.ReadList, error) {
		read, err := LocalCRLReader(x, urls)
		if err != nil {
			return nil, err
		}
		return func(_ context.Context, raw string) ([]byte, error) { return read(cancelled, raw) }, nil
	})
	require.NoError(t, err)
	f.r = r
	c := f.propose(t, []decision.IssuerState{decision.Active}, nil)
	require.NoError(t, r.Prepublish(t.Context(), permit(c, authority.PublishCandidate), c, f.refs[0]))
	_, err = r.Activate(t.Context(), permit(c, authority.ChangeRevision), c)
	require.NoError(t, err)
	cfg := &config.Config{
		DB:              &db.Config{Type: "bbolt", DataSource: filepath.Join(t.TempDir(), "ca.db")},
		AuthorityConfig: &config.AuthConfig{},
	}
	auth, err := authority.NewEmbedded(authority.WithConfig(cfg), authority.WithX509Signer(f.keys[0].cert, f.keys[0].key),
		authority.WithX509RootCerts(f.keys[0].cert), authority.WithIssuerRuntime(r))
	require.NoError(t, err)
	err = auth.GenerateCertificateRevocationList()
	require.ErrorIs(t, err, registry.ErrUncertain)
	require.ErrorIs(t, err, context.Canceled)
	require.NoError(t, auth.Shutdown())
	saved, err := f.s.CRLStatus(f.refs[0])
	require.NoError(t, err)
	require.NotNil(t, saved.Pending)
	require.NotZero(t, saved.Staged)
	c = f.restart(t, c)
	_, err = f.r.Reopen(t.Context(), permit(c, authority.ReopenRevision), c)
	require.Error(t, err)
	require.Error(t, f.r.Repair(t.Context(), permit(c, authority.InspectRevision), c))
	require.NoError(t, f.r.Repair(t.Context(), permit(c, authority.RepairPublication), c))
	_, err = f.r.Current()
	require.ErrorIs(t, err, registry.ErrMissing)
	_, err = f.r.Reopen(t.Context(), permit(c, authority.ReopenRevision), c)
	require.NoError(t, err)
	h, err := f.s.CRLStatus(f.refs[0])
	require.NoError(t, err)
	require.Nil(t, h.Pending)
	require.Equal(t, saved.Staged, h.Published.Fingerprint)
	require.Equal(t, saved.Pending.Number, h.Published.Number)
}

// The storage and catalog operations are real. Stop at the boundary between
// the durable transaction and the acknowledgement to the live coordinator.
func TestIssuerRuntimeLostAcknowledgement(t *testing.T) {
	f := newRuntimeFixture(t, []scopedKey{newScopedKey(t, "first")}, []string{"http://issuer.test/crl"})
	ctx := t.Context()
	first := f.propose(t, []decision.IssuerState{decision.Active}, nil)
	require.NoError(t, f.r.Prepublish(ctx, permit(first, authority.PublishCandidate), first, f.refs[0]))
	active, err := f.r.Activate(ctx, permit(first, authority.ChangeRevision), first)
	require.NoError(t, err)
	next := f.propose(t, []decision.IssuerState{decision.RevocationOnly}, nil)
	require.NoError(t, f.r.Validate(ctx, permit(next, authority.InspectRevision), next))
	transport, cancel := context.WithCancel(ctx)
	defer cancel()
	// Drop the result of the same guarded call made by Activate. Cancellation
	// cannot undo the commit. No new in-memory snapshot was installed.
	_, err = next.Keys.Activate(transport, f.g, f.s, next.Activation)
	require.NoError(t, err)
	cancel()
	require.ErrorIs(t, transport.Err(), context.Canceled)
	_, err = f.r.Current()
	require.ErrorIs(t, err, registry.ErrConflict)
	_, err = f.r.Activate(ctx, permit(next, authority.ChangeRevision), next)
	require.ErrorIs(t, err, registry.ErrConflict)
	head, err := f.s.CurrentRevision()
	require.NoError(t, err)
	require.Equal(t, active.Revision.Number+1, head.Number)
	require.Equal(t, next.Activation.Candidate, head.Candidate)
	require.NoError(t, next.Keys.Close())
	next = f.restart(t, next)
	status, err := f.r.Reopen(ctx, permit(next, authority.ReopenRevision), next)
	require.NoError(t, err)
	require.Equal(t, head, status.Revision)
	state, err := f.s.IssuerState(f.paths[0].Generation)
	require.NoError(t, err)
	require.Equal(t, decision.RevocationOnly, state)
}

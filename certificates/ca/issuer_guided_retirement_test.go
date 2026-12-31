// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/stretchr/testify/require"
)

func rejectDirectRetirement(t *testing.T, admin *AdminClient, old observedLeaf, from string, active *authority.IssuerPlanView, publication []byte) {
	t.Helper()
	ctx := t.Context()
	request := authority.IssuerPlanRequest{
		Name: "retire-direct", Action: "retire", From: from,
		Certificates: publicHex(sha256.Sum256(old.cert.Raw)),
		Commitments:  publicHex(sha256.Sum256(old.id[:])),
		Publication:  publicHex(sha256.Sum256(publication)),
	}
	_, err := admin.CreateIssuerPlanWithContext(ctx, request)
	var failure *IssuerAdminError
	require.ErrorAs(t, err, &failure)
	require.Equal(t, http.StatusConflict, failure.HTTPStatus)
	current, err := admin.GetIssuerRevisionWithContext(ctx, "")
	require.NoError(t, err)
	require.Equal(t, active.Candidate, current.Candidate)
	require.Equal(t, active.Revision, current.Revision)
}

// Exercise the actual service clock and signed lists. The external inventory
// for this isolated authority consists of one leaf and its issuance receipt.
func checkGuidedRetirement(t *testing.T, f issuerFileFixture, instance *CA, owned *LocalIssuerService, admin *AdminClient, native transitionClient, old observedLeaf, from string, run func(string, ...string) []byte) {
	t.Helper()
	ctx := t.Context()
	s := owned.store
	base, err := s.CurrentRevision()
	require.NoError(t, err)
	snapshot, err := s.LoadProposal(base.Candidate)
	require.NoError(t, err)
	first := snapshot.Spec.Issuers[0]
	require.Equal(t, f.generation, first.Path.Generation)
	previous, err := admin.GetIssuerRevisionWithContext(ctx, f.generation.String())
	require.NoError(t, err)
	require.Equal(t, decision.RevocationOnly, previous.Issuers[0].State)
	chain := previous.Issuers[0].DER
	require.Len(t, chain, 2)
	root, err := x509.ParseCertificate(chain[0])
	require.NoError(t, err)
	require.Equal(t, old.issuer.Raw, chain[1])
	require.NoError(t, root.CheckSignatureFrom(root))
	require.NoError(t, old.issuer.CheckSignatureFrom(root))
	require.NoError(t, old.cert.CheckSignatureFrom(old.issuer))
	receipt, err := s.Receipt(old.id)
	require.NoError(t, err)
	require.Equal(t, old.cert.Raw, receipt.Leaf)
	endpoint := transitionIssuer{url: "http://" + f.cfg.InsecureAddress + "/crl/first", cert: old.issuer}
	before := native.readList(t, endpoint)
	plan := authority.IssuerPlanRequest{
		Name: "retire-old", Action: "retire", From: from,
		Certificates: publicHex(sha256.Sum256(old.cert.Raw)),
		Commitments:  publicHex(sha256.Sum256(old.id[:])),
		Publication:  publicHex(sha256.Sum256(before)),
	}
	state := func(want string) {
		t.Helper()
		v, e := admin.GetIssuerPlanWithContext(ctx, "old-revocation-only")
		require.NoError(t, e)
		for _, o := range v.Obligations {
			if o.Generation == f.generation {
				require.Equal(t, want, o.LocalClosure)
				require.Zero(t, o.Outstanding)
				require.Equal(t, uint64(1), o.Issued)
				require.NotNil(t, o.LastExpiry)
				require.True(t, old.cert.NotAfter.Equal(*o.LastExpiry))
				return
			}
		}
		t.Fatal("issuer missing from obligations")
	}
	refuse := func(request authority.IssuerPlanRequest, status int) {
		t.Helper()
		review, e := admin.CreateIssuerPlanWithContext(ctx, request)
		if e == nil {
			_, e = admin.ApplyIssuerPlanWithContext(ctx, review.ID, authority.IssuerPlanApproval{Name: review.Name, Version: review.Version, Fingerprint: review.Fingerprint})
		}
		var failure *IssuerAdminError
		require.ErrorAs(t, e, &failure)
		require.Equal(t, status, failure.HTTPStatus, request.Name)
		current, e := s.CurrentRevision()
		require.NoError(t, e)
		require.Equal(t, base, current)
		require.NoError(t, s.CheckSignerAccess(first.Path))
	}
	remaining := time.Until(old.cert.NotAfter)
	t.Logf("retirement precondition remaining_ms=%d", remaining.Milliseconds())
	require.Positive(t, remaining, "issuer fixture expired before the premature retirement check")
	state("unexpired-certificates")
	plan.Name = "retire-before-expiry"
	refuse(plan, http.StatusConflict)
	delay := time.Until(old.cert.NotAfter) + time.Millisecond
	require.Positive(t, delay)
	require.Less(t, delay, f.cfg.AuthorityConfig.Claims.DefaultTLSDur.Duration+6*time.Second)
	select {
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	case <-time.After(delay):
	}
	state("incomplete")
	plan.Name = "retire-before-crl"
	refuse(plan, http.StatusConflict)
	require.ErrorIs(t, s.CheckPublicationEvidence(first.CRLScope), registry.ErrConflict)
	require.NoError(t, instance.auth.ScopedLists().Publish(ctx, first.CRLScope))
	require.NoError(t, s.CheckPublicationEvidence(first.CRLScope))
	after := native.readList(t, endpoint)
	a, err := x509.ParseRevocationList(before)
	require.NoError(t, err)
	b, err := x509.ParseRevocationList(after)
	require.NoError(t, err)
	require.NoError(t, b.CheckSignatureFrom(old.issuer))
	require.Equal(t, a.Number.Uint64()+1, b.Number.Uint64())
	require.Len(t, b.RevokedCertificateEntries, 1)
	require.Equal(t, old.cert.SerialNumber, b.RevokedCertificateEntries[0].SerialNumber)
	state("verified")
	plan.Publication = publicHex(sha256.Sum256(after))
	incomplete := plan
	incomplete.Name = "retire-incomplete"
	incomplete.Commitments = ""
	refuse(incomplete, http.StatusBadRequest)
	plan.Name = "retire-final"
	var review, committed *authority.IssuerPlanView
	if run != nil {
		require.NoError(t, json.Unmarshal(run("plan", "--name="+plan.Name, "--action=retire", "--from="+from, "--certificates="+plan.Certificates, "--commitments="+plan.Commitments, "--publication="+plan.Publication), &review))
	} else {
		review, err = admin.CreateIssuerPlanWithContext(ctx, plan)
		require.NoError(t, err)
	}
	require.Equal(t, plan, review.Intent)
	start := time.Now()
	if run != nil {
		require.NoError(t, json.Unmarshal(run("apply", "--plan="+plan.Name, "--approve="+review.Fingerprint), &committed))
	} else {
		consent := authority.IssuerPlanApproval{Name: review.Name, Version: review.Version, Fingerprint: review.Fingerprint}
		committed, err = admin.ApplyIssuerPlanWithContext(ctx, review.ID, consent)
		require.NoError(t, err)
	}
	t.Logf("timing retire_us=%d", time.Since(start).Microseconds())
	require.Equal(t, review.ID, committed.ID)
	require.Equal(t, review.Fingerprint, committed.Fingerprint)
	require.True(t, committed.Adopted)
	require.Equal(t, base.Number+1, committed.Revision)
	assertActiveCheckpoint(t, f.filename, committed)
	require.ErrorIs(t, s.CheckSignerAccess(first.Path), registry.ErrConflict)
	archived, err := s.Receipt(old.id)
	require.NoError(t, err)
	require.Equal(t, receipt, archived)
	historical, err := admin.GetIssuerRevisionWithContext(ctx, f.generation.String())
	require.NoError(t, err)
	require.Equal(t, decision.Retired, historical.Issuers[0].State)
	require.Equal(t, chain, historical.Issuers[0].DER)
	current, err := admin.GetIssuerRevisionWithContext(ctx, "")
	require.NoError(t, err)
	require.Equal(t, committed.Candidate, current.Candidate)
	require.Len(t, current.Issuers, 2)
	for _, issuer := range current.Issuers {
		if issuer.Generation != f.generation {
			require.Equal(t, decision.Active, issuer.State)
			require.NotEmpty(t, issuer.Certificates)
			require.NotEqual(t, previous.Issuers[0].Certificates[0], issuer.Certificates[0])
		}
	}
	for _, binding := range current.Bindings {
		require.NotEqual(t, f.generation, binding.Default)
		require.NotContains(t, binding.Allowed, f.generation)
	}
	_, err = admin.CreateIssuerPlanWithContext(ctx, authority.IssuerPlanRequest{Name: "reopen-old", Action: "revocation-only", From: from})
	require.Error(t, err)
	assertActiveCheckpoint(t, f.filename, committed)
}

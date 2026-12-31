// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"encoding/json"
	"net"
	"net/http"
	"os"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/stretchr/testify/require"
)

func readGuidedCheckpoint(t *testing.T, file string) IssuerServiceFile {
	t.Helper()
	raw, err := os.ReadFile(file)
	require.NoError(t, err)
	info, err := os.Stat(file)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0600), info.Mode().Perm())
	var doc IssuerServiceFile
	require.NoError(t, json.Unmarshal(raw, &doc))
	require.NotNil(t, doc.Checkpoint)
	d, err := witnessDigest(doc)
	require.NoError(t, err)
	require.Equal(t, d, doc.Checkpoint.Digest)
	return doc
}
func assertWaitingCheckpoint(t *testing.T, path string, v *authority.IssuerPlanView) {
	t.Helper()
	doc := readGuidedCheckpoint(t, path)
	n := doc.Checkpoint.Next
	require.NotNil(t, n)
	require.Equal(t, doc.Revision, n.Base)
	require.Equal(t, v.Base, n.Base.Number)
	require.Equal(t, v.ID, n.Plan.ID)
	require.Equal(t, v.Version, n.Plan.Version)
	require.Equal(t, v.Candidate, publicHex(n.Target.Candidate))
	require.Equal(t, v.Fingerprint, publicHex(n.Fingerprint))
	require.Equal(t, v.Decision, publicHex(n.Approval))
}
func assertActiveCheckpoint(t *testing.T, path string, v *authority.IssuerPlanView) {
	t.Helper()
	doc := readGuidedCheckpoint(t, path)
	require.Nil(t, doc.Checkpoint.Next)
	require.NotNil(t, doc.Checkpoint.Selection)
	require.Equal(t, v.Revision, doc.Revision.Number)
	require.Equal(t, v.Candidate, publicHex(doc.Revision.Candidate))
}

func verifyGuidedRestart(t *testing.T, f issuerFileFixture, instance *CA, owned *LocalIssuerService, first *authority.IssuerPlanView, approval authority.IssuerPlanApproval, admin *AdminClient, firstWitness []byte, retired bool) {
	t.Helper()
	ctx := t.Context()
	head, err := owned.store.CurrentRevision()
	require.NoError(t, err)
	if retired {
		require.Equal(t, first.Revision+3, head.Number)
	} else {
		require.Equal(t, first.Revision+2, head.Number)
	}
	doc := readGuidedCheckpoint(t, f.filename)
	require.Equal(t, head, doc.Revision)
	require.Equal(t, f.doc.Administration, doc.Administration)
	proposal, err := owned.store.LoadProposal(head.Candidate)
	require.NoError(t, err)
	// The preceding passive revocation deliberately leaves the old CRL
	// behind. Complete that distinct action while the publisher is online.
	for _, issuer := range proposal.Spec.Issuers {
		if issuer.Path.Generation == f.generation {
			if retired {
				require.ErrorIs(t, owned.store.CheckSignerAccess(issuer.Path), registry.ErrConflict)
				continue
			}
			require.ErrorIs(t, owned.store.CheckPublicationEvidence(issuer.CRLScope), registry.ErrConflict)
			require.NoError(t, instance.auth.ScopedLists().Publish(ctx, issuer.CRLScope))
			require.NoError(t, owned.store.CheckPublicationEvidence(issuer.CRLScope))
		}
	}
	scope := proposal.Spec.Issuers[1].CRLScope
	crl, err := owned.store.CRLStatus(scope)
	require.NoError(t, err)
	require.NoError(t, instance.Stop())
	require.NoError(t, owned.Close())
	// A candidate cannot replace this replica's witness by presenting a
	// committed head alone. An altered pin must fail before serving.
	reference := checkRestoreRefusals(t, f)
	raw, err := os.ReadFile(f.filename)
	require.NoError(t, err)
	doc.Revision = f.doc.Revision
	writeIssuerDocument(t, f.filename, doc)
	bad, err := LoadIssuerService(ctx, f.cfg, f.filename)
	require.Error(t, err)
	require.Nil(t, bad)
	// Start with the correct, independently retained older checkpoint.
	// SQL replicas can prove the entire chain. A local single writer must
	// retain its own intention. Neither path may reconstruct a new grant.
	require.NoError(t, os.WriteFile(f.filename, firstWitness, 0600))
	if f.doc.RegistryDatabase == nil {
		old, e := LoadIssuerService(ctx, f.cfg, f.filename)
		require.ErrorIs(t, e, registry.ErrConflict)
		require.Nil(t, old)
		require.NoError(t, os.WriteFile(f.filename, raw, 0600))
	} else {
		// A different operator's local anchor is not supplied by SQL.
		prior := readGuidedCheckpoint(t, f.filename)
		require.NotNil(t, prior.Checkpoint.Selection)
		require.Nil(t, prior.Checkpoint.Next)
		require.Equal(t, first.Revision, prior.Revision.Number)
		root := prior.Checkpoint.Anchors["R2"].Path
		require.NoError(t, os.Rename(root, root+".hold"))
		untrusted, e := LoadIssuerService(ctx, f.cfg, f.filename)
		require.Error(t, e)
		require.Nil(t, untrusted)
		require.Equal(t, prior.Revision, readGuidedCheckpoint(t, f.filename).Revision)
		require.NoError(t, os.Rename(root+".hold", root))
		// Maintenance resolves the same chain and reports the revision it used.
		repaired, e := RefreshIssuerCRLs(ctx, f.cfg, f.filename)
		require.NoError(t, e)
		require.Equal(t, head, repaired)
		require.NoError(t, os.WriteFile(f.filename, firstWitness, 0600))
	}
	require.NoError(t, os.Remove(f.filename+".revision"))
	_, err = RefreshIssuerCRLs(ctx, f.cfg, f.filename)
	require.ErrorIs(t, err, errIssuerFreshness)
	missing, err := LoadIssuerService(ctx, f.cfg, f.filename)
	require.ErrorIs(t, err, errIssuerFreshness)
	require.Nil(t, missing)
	fresh, err := LoadIssuerServiceForRestore(ctx, f.cfg, f.filename, reference)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, fresh.Close()) })
	restoredRef, err := readIssuerReference(f.filename + ".revision")
	require.NoError(t, err)
	require.Equal(t, confirmedIssuerReference(doc, head), restoredRef)
	require.NoError(t, fresh.Service().Runtime().CheckConfiguration(f.cfg))
	if retired {
		require.ErrorIs(t, fresh.store.CheckSignerAccess(proposal.Spec.Issuers[0].Path), registry.ErrConflict)
	}
	next, err := New(f.cfg, WithQuiet(true), WithIssuerService(fresh.Service()))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, next.Stop()) })
	l, err := net.Listen("tcp", f.cfg.Address)
	require.NoError(t, err)
	roots := serveBudgetListener(t, next, next.srv, l)
	root, err := authority.LoadServiceTLSRoot(f.cfg.ServiceTLS.Root)
	require.NoError(t, err)
	roots.AddCert(root)
	plain, err := net.Listen("tcp", f.cfg.InsecureAddress)
	require.NoError(t, err)
	serveBudgetListener(t, next, next.insecureSrv, plain)
	replay, err := admin.ApplyIssuerPlanWithContext(ctx, first.ID, approval)
	require.NoError(t, err)
	require.Equal(t, first.Revision, replay.Revision)
	require.Equal(t, first.Candidate, replay.Candidate)
	require.False(t, replay.Adopted)
	after, err := fresh.store.CRLStatus(scope)
	require.NoError(t, err)
	require.Equal(t, crl, after)
	require.Equal(t, head, readGuidedCheckpoint(t, f.filename).Revision)
	require.Equal(t, doc.Administration, readGuidedCheckpoint(t, f.filename).Administration)
	native := newTransitionClient(t, f.cfg, roots, f.signer)
	native.issue(t, "restarted.example", false, first.ID, http.StatusCreated)
	_, err = fresh.store.CommittedSuccessor(ctx, registry.Revision{Number: head.Number - 1, Candidate: head.Candidate})
	require.ErrorIs(t, err, registry.ErrConflict)
}

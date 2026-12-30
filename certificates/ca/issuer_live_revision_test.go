// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

type liveIssuerProposal struct {
	next     *config.Config
	document IssuerBootstrapFile
	filename string
	scope    registry.Digest
	issuer   []byte
	ref      registry.Digest
}

func liveIssuerAppend(t *testing.T, s *LocalIssuerService, current *config.Config, doc IssuerServiceFile, waiting func()) liveIssuerProposal {
	t.Helper()
	active, err := s.store.CurrentRevision()
	require.NoError(t, err)
	p, err := s.store.LoadProposal(active.Candidate)
	require.NoError(t, err)
	material, _, _ := issuerInitializationFixture(t, registry.Bolt, "softkms")
	material.Subject.CommonName = "online-next-" + uuid.NewString()
	request := enrollmentFromInitialization(material)
	filename := filepath.Join(t.TempDir(), "enroll.json")
	writeEnrollment(t, filename, request)
	enrolled, err := s.CreateIssuerCSR(t.Context(), filename)
	require.NoError(t, err)
	_, saved, err := s.EnrollmentCSR(t.Context(), enrolled.ID)
	require.NoError(t, err)
	require.Equal(t, enrolled.CSR, saved)
	_, err = s.CreateIssuerCSR(t.Context(), filename)
	require.ErrorIs(t, err, registry.ErrConflict)
	waiting()
	csr, err := x509.ParseCertificateRequest(enrolled.CSR)
	require.NoError(t, err)
	root, child, parent := signInitialRequestWithStatus(t, csr)
	anchor := sha256.Sum256(root)
	require.NoError(t, s.PinAnchor(t.Context(), root, anchor, time.Now()))
	path, err := s.RegisterPath(t.Context(), enrolled.Generation, enrolled.KeyRef, anchor, [][]byte{child}, time.Now())
	require.NoError(t, err)
	require.NoError(t, s.RecordParent(t.Context(), path, parent, time.Now(), 0))
	scope, err := s.RegisterCRLScope(t.Context(), registry.CRLScope{Owner: path, IDP: "http://" + current.InsecureAddress + "/crl/" + enrolled.Generation.String()})
	require.NoError(t, err)
	_, algorithm, err := decision.ParseSigningKey(csr.RawSubjectPublicKeyInfo)
	require.NoError(t, err)
	spec := p.Spec
	spec.Issuers = append(spec.Issuers, registry.IssuerSpec{Path: path, KeyRef: enrolled.KeyRef, Profile: algorithm, State: decision.Active, CRLScope: scope})
	spec.Bindings[0].Allowed = append(spec.Bindings[0].Allowed, path.Generation)
	spec.Bindings[0].Default = path.Generation
	var selection map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(startupSelectionDocument(t, current, s.store, spec), &selection))
	next := *current
	require.NoError(t, json.Unmarshal(selection["root"], &next.Root))
	next.Issuers, next.IssuerBindings = selection["issuers"], selection["issuerBindings"]
	policies, err := storedIssuerPolicies(s.store, active.Candidate, time.Now())
	require.NoError(t, err)
	rows := listenerRules(spec.Issuers)
	rows.Certificates, rows.Revocation = policies.Certificates, policies.Revocation
	row := policies.Certificates[0]
	row.Scope.Generation = path.Generation
	row.Scope.Signer = algorithm
	row.Provisioner.Issue = decision.Allow
	rows.Certificates = append(rows.Certificates, row)
	rows.Revocation = append(rows.Revocation, authority.RevocationGrant{Token: true, Policy: decision.Policy{Scope: row.Scope, Global: decision.Rights{Revoke: decision.Allow}}})
	rows.LifetimeSeconds = policies.LifetimeSeconds
	doc.Revision = active
	doc.Administration = nil
	doc.PendingRevision = nil
	material.Source.KeyRef = hex.EncodeToString(enrolled.KeyRef[:])
	doc.Sources = append(append([]IssuerSourceFile{}, doc.Sources...), material.Source)
	document := IssuerBootstrapFile{Service: doc, Approval: sha256.Sum256([]byte(uuid.NewString())), Policies: rows}
	manifest := filepath.Join(t.TempDir(), "candidate.json")
	writeBootstrap(t, manifest, document)
	return liveIssuerProposal{next: &next, document: document, filename: manifest, scope: scope, issuer: child}
}

func TestIssuerLiveTwoRevisions(t *testing.T) {
	f := issuerFileSetupMode(t, "softkms", true)
	f.doc.Administration[0].Validate = true
	f.doc.Administration[0].Activate = true
	writeIssuerDocument(t, f.filename, f.doc)
	s, err := LoadIssuerService(t.Context(), f.cfg, f.filename)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, s.Close()) })
	instance, err := New(f.cfg, WithQuiet(true), WithIssuerService(s.Service()))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, instance.Stop()) })
	roots := serveBudgetListener(t, instance, instance.srv, f.listeners[0])
	root, err := authority.LoadServiceTLSRoot(f.cfg.ServiceTLS.Root)
	require.NoError(t, err)
	roots.AddCert(root)
	serveBudgetListener(t, instance, instance.insecureSrv, f.listeners[1])
	client := newTransitionClient(t, f.cfg, roots, f.signer)
	actor := issuerAPIClient{http: client.http, base: "https://" + f.cfg.Address, credentials: issuerFileAdminClient(t, f, "operator"), sdk: true, root: f.cfg.ServiceTLS.Root}
	pid := os.Getpid()
	initial := f.doc.Revision
	doc := f.doc
	current := f.cfg
	old := client.issue(t, "before-live.example", false, uuid.Nil, http.StatusCreated)
	for round := 0; round < 2; round++ {
		t.Logf("live transition %d", round+1)
		proposal := liveIssuerAppend(t, s, current, doc, func() { client.issue(t, "waiting-parent.example", false, uuid.Nil, http.StatusCreated) })
		// The original independently pinned startup document stays unchanged.
		require.Equal(t, initial, s.document.Revision)
		proposal.ref, err = s.PrepareNextIssuerRevision(t.Context(), current, proposal.next, proposal.filename)
		require.NoError(t, err)
		repeated, err := s.PrepareNextIssuerRevision(t.Context(), current, proposal.next, proposal.filename)
		require.NoError(t, err)
		require.Equal(t, proposal.ref, repeated, "identical preparation reads the immutable proposal")
		head, err := s.store.CurrentRevision()
		require.NoError(t, err)
		require.Equal(t, doc.Revision, head)
		publication, err := s.store.CRLStatus(proposal.scope)
		require.NoError(t, err)
		require.Empty(t, publication.Reserved)
		client.issue(t, "while-prepared.example", false, uuid.Nil, http.StatusCreated)
		// Several immutable proposals may coexist; only one may be staged.
		alternate := proposal.document
		alternate.Approval = sha256.Sum256([]byte(uuid.NewString()))
		alternateFile := filepath.Join(t.TempDir(), "alternate.json")
		writeBootstrap(t, alternateFile, alternate)
		alternateRef, err := s.PrepareNextIssuerRevision(t.Context(), current, proposal.next, alternateFile)
		require.NoError(t, err)
		require.NotEqual(t, proposal.ref, alternateRef)
		_, err = s.store.LoadProposal(alternateRef)
		require.NoError(t, err)
		// A changed approved manifest or key source cannot reuse the digest.
		require.ErrorIs(t, s.StageIssuerRevision(t.Context(), current, proposal.next, alternateFile, proposal.ref), registry.ErrConflict)
		badSource := proposal.document
		badSource.Service.Sources = append([]IssuerSourceFile{}, badSource.Service.Sources...)
		last := len(badSource.Service.Sources) - 1
		key := *badSource.Service.Sources[last].Software
		key.PasswordFile = filepath.Join(t.TempDir(), "absent")
		badSource.Service.Sources[last].Software = &key
		badSourceFile := filepath.Join(t.TempDir(), "missing-factor.json")
		writeBootstrap(t, badSourceFile, badSource)
		require.Error(t, s.StageIssuerRevision(t.Context(), current, proposal.next, badSourceFile, proposal.ref))
		cancelled, cancel := context.WithCancel(t.Context())
		cancel()
		require.ErrorIs(t, s.StageIssuerRevision(cancelled, current, proposal.next, proposal.filename, proposal.ref), context.Canceled)
		// Refused source/settings do not close the shared provider or active store.
		bad := *proposal.next
		bad.Address = "127.0.0.1:1"
		_, err = s.PrepareNextIssuerRevision(t.Context(), current, &bad, proposal.filename)
		require.Error(t, err)
		client.issue(t, "after-refusal.example", false, uuid.Nil, http.StatusCreated)
		require.NoError(t, s.PublishNextIssuerCRL(t.Context(), current, proposal.next, proposal.filename, proposal.ref, proposal.scope))
		require.ErrorIs(t, s.PublishNextIssuerCRL(t.Context(), current, proposal.next, proposal.filename, proposal.ref, proposal.scope), registry.ErrConflict)
		var wg sync.WaitGroup
		results := make(chan error, 2)
		for i := 0; i < 2; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				results <- s.StageIssuerRevision(t.Context(), current, proposal.next, proposal.filename, proposal.ref)
			}()
		}
		wg.Wait()
		close(results)
		success := 0
		for e := range results {
			if e == nil {
				success++
			} else {
				require.ErrorIs(t, e, registry.ErrConflict)
			}
		}
		require.Equal(t, 1, success)
		require.ErrorIs(t, s.StageIssuerRevision(t.Context(), current, proposal.next, alternateFile, alternateRef), registry.ErrConflict)
		require.NoError(t, s.WithdrawIssuerRevision(t.Context()))
		client.issue(t, "after-withdraw.example", false, uuid.Nil, http.StatusCreated)
		require.NoError(t, s.StageIssuerRevision(t.Context(), current, proposal.next, proposal.filename, proposal.ref))
		input := map[string]any{"authority": s.store.AuthorityID(), "epoch": s.store.Epoch(), "expectedRevision": head.Number, "candidate": hex.EncodeToString(proposal.ref[:])}
		actor.call(t, "POST", "/issuer-revisions/validate", input, http.StatusOK)
		actor.call(t, "POST", "/issuer-revisions/activate", input, http.StatusOK)
		// Previously issued certificates retain their original revocation owner.
		client.revoke(t, old)
		revocation, err := s.store.Revocation(old.id)
		require.NoError(t, err)
		require.NoError(t, instance.auth.ScopedLists().Publish(t.Context(), revocation.Scope))
		der, err := s.store.PublishedCRL(revocation.Scope, time.Now())
		require.NoError(t, err)
		list, err := x509.ParseRevocationList(der)
		require.NoError(t, err)
		require.NoError(t, list.CheckSignatureFrom(old.issuer))
		require.Len(t, list.RevokedCertificateEntries, 1)
		require.Zero(t, old.cert.SerialNumber.Cmp(list.RevokedCertificateEntries[0].SerialNumber))
		leaf := client.issue(t, "after-live.example", false, uuid.Nil, http.StatusCreated)
		require.Equal(t, proposal.issuer, leaf.issuer.Raw)
		old = leaf
		require.ErrorIs(t, s.StageIssuerRevision(t.Context(), current, proposal.next, alternateFile, alternateRef), registry.ErrConflict)
		actor.call(t, "POST", "/issuer-revisions/activate", input, http.StatusConflict)
		_, err = s.PrepareNextIssuerRevision(t.Context(), current, proposal.next, proposal.filename)
		require.ErrorIs(t, err, registry.ErrConflict)
		status, err := s.Service().Runtime().Current()
		require.NoError(t, err)
		doc = proposal.document.Service
		doc.Revision = status.Revision
		current = proposal.next
		require.Equal(t, pid, os.Getpid())
		require.Equal(t, f.cfg.Address, f.listeners[0].Addr().String())
	}
	require.Equal(t, initial.Number+2, doc.Revision.Number)
	// Only the active catalog retains a provider lease after old catalogs drain.
	pool := s.providerPool()
	pool.mu.Lock()
	providers := len(pool.entries)
	users := pool.entries["softkms"].users
	pool.mu.Unlock()
	require.Equal(t, 1, providers)
	require.Equal(t, 1, users)
	require.NoError(t, instance.Stop())
	require.NoError(t, s.Close())
	require.Empty(t, pool.entries)
	_, err = s.CreateIssuerCSR(t.Context(), "unused-after-close")
	require.ErrorIs(t, err, registry.ErrClosed)
}

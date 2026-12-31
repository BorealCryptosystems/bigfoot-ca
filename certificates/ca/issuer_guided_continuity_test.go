// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func exerciseSameDN(t *testing.T, instance *CA, owned *LocalIssuerService, f issuerFileFixture, admin *AdminClient, run func(string, ...string) []byte, v *authority.IssuerPlanView, in authority.IssuerPlanImport, old observedLeaf, native transitionClient, soft, pass string) {
	t.Helper()
	ctx := t.Context()
	s := owned.store
	marshal := func(x any) []byte { b, e := json.Marshal(x); require.NoError(t, e); return b }
	dir := t.TempDir()
	file := func(name string, b []byte) string {
		path := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(path, b, 0600))
		return path
	}
	head, err := s.CurrentRevision()
	require.NoError(t, err)
	current, err := admin.GetIssuerRevisionWithContext(ctx, "")
	require.NoError(t, err)
	require.Len(t, current.Issuers, 1)
	src := current.Issuers[0]
	source := registry.IssuerSpec{Path: registry.Path{Generation: src.Generation}}
	source.Path.Version, err = issuerDigest(src.Version)
	require.NoError(t, err)
	source.Path.Chain, err = issuerDigest(src.Chain)
	require.NoError(t, err)
	source.CRLScope, err = issuerDigest(src.Scope)
	require.NoError(t, err)
	require.Len(t, old.cert.CRLDistributionPoints, 1)
	oldURL := old.cert.CRLDistributionPoints[0]
	prior := native.readList(t, transitionIssuer{cert: old.issuer, url: oldURL})
	before, err := x509.ParseRevocationList(prior)
	require.NoError(t, err)
	child, err := x509.ParseCertificate(in.Chain[1])
	require.NoError(t, err)
	require.Equal(t, old.issuer.RawSubject, child.RawSubject)
	require.NotEqual(t, old.issuer.RawSubjectPublicKeyInfo, child.RawSubjectPublicKeyInfo)
	_, err = admin.ImportIssuerPlanWithContext(ctx, v.ID, in)
	require.Error(t, err)
	client := sha256.Sum256([]byte("X.509 publication verifier"))
	req := registry.ContinuityRequest{Authority: v.Authority, Epoch: v.Epoch, Revision: v.Base, Source: source.Path, SourceScope: source.CRLScope, Target: v.ID, Anchor: sha256.Sum256(in.Chain[0]), Intermediates: in.Chain[1:], MaxAgeSeconds: v.Intent.ParentMaxAge, MaxUses: 64, Mode: registry.PartitionedLists, IDP: v.Intent.DistributionPoint, Clients: []registry.Digest{client}}
	if oldURL == req.IDP {
		req.Mode = registry.ContinuousList
	}
	importPlan := func() *authority.IssuerPlanView {
		t.Helper()
		if run == nil {
			a, e := admin.ImportIssuerPlanWithContext(ctx, v.ID, in)
			require.NoError(t, e)
			return a
		}
		var bundle []byte
		for _, cert := range in.Chain {
			bundle = append(bundle, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert})...)
		}
		var a authority.IssuerPlanView
		require.NoError(t, json.Unmarshal(run("import", "--plan=E2", "--chain="+file("bundle", bundle), "--parent-crl="+file("parent", in.ParentCRL), "--continuity="+file("proof", in.Continuity)), &a))
		return &a
	}
	wrong := req
	wrong.Source.Generation = v.ID
	in.Continuity = marshal(IssuerContinuityFile{Request: wrong})
	_, err = admin.ImportIssuerPlanWithContext(ctx, v.ID, in)
	require.Error(t, err)
	in.Continuity = marshal(IssuerContinuityFile{Request: req})
	start := time.Now()
	measure := func(label string) { t.Logf("timing dn_%s_us=%d", label, time.Since(start).Microseconds()) }
	preview := importPlan()
	measure("preview")
	var d IssuerContinuityFile
	require.NoError(t, json.Unmarshal(preview.Rehearsal, &d))
	require.NotNil(t, d.Proof)
	require.Nil(t, d.Proposal)
	require.Zero(t, d.Request.KeyRef)
	require.Zero(t, d.Proof.Operator)
	proof := d.Proof
	pin, err := os.ReadFile(pass)
	require.NoError(t, err)
	defer clear(pin)
	key, err := pemutil.Read(soft, pemutil.WithPassword(pin))
	require.NoError(t, err)
	signer := key.(*ecdsa.PrivateKey)
	at := time.Now().UTC().Truncate(time.Second)
	_, tbs := continuityTestLeaf(t, child, req.IDP, 89823, at)
	proof.TrialLeaf = continuityTestSign(t, signer, tbs)
	n := int64(1)
	if req.Mode == registry.ContinuousList {
		n = before.Number.Int64() + 1
	}
	proof.TrialCRL = continuityTestSign(t, signer, continuityTestList(t, child, req.IDP, n, nil, at))
	proof.Writers = []uuid.UUID{uuid.New()}
	proof.Exclusion = sha256.Sum256(marshal(proof.Writers))
	read := func(leaf []byte, issuer *x509.Certificate, anchor []byte, url string, good, bad []byte) registry.ContinuityReading {
		t.Helper()
		root, e := x509.ParseCertificate(anchor)
		require.NoError(t, e)
		chain := []*x509.Certificate{{Raw: leaf}}
		if string(root.Raw) != string(issuer.Raw) {
			chain = append(chain, issuer)
		}
		verified, e := composite.VerifyRevocationTarget(chain, []*x509.Certificate{root}, time.Now())
		require.NoError(t, e)
		_, e = verified.CheckPublication(good, time.Now(), nil)
		require.NoError(t, e)
		_, e = verified.CheckPublication(bad, time.Now(), nil)
		require.Error(t, e)
		r := registry.ContinuityReading{Candidate: proof.Candidate, Client: client, URL: url, Leaf: sha256.Sum256(leaf), Accepted: sha256.Sum256(good), Rejected: sha256.Sum256(bad)}
		r.Report = sha256.Sum256(marshal(r))
		return r
	}
	chain, err := admin.GetIssuerRevisionWithContext(ctx, source.Path.Generation.String())
	require.NoError(t, err)
	oldRead := func(other []byte) registry.ContinuityReading {
		return read(old.cert.Raw, old.issuer, chain.Issuers[0].DER[0], oldURL, prior, other)
	}
	newRead := func(list []byte) registry.ContinuityReading {
		return read(proof.TrialLeaf, child, in.Chain[0], req.IDP, list, prior)
	}
	in.Continuity = marshal(d)
	_, err = admin.ImportIssuerPlanWithContext(ctx, v.ID, in)
	require.Error(t, err)
	proof.Readings = []registry.ContinuityReading{oldRead(proof.TrialCRL), newRead(proof.TrialCRL)}
	in.Continuity = marshal(d)
	other := issuerFileAdminClient(t, f, "alternate", old.issuer)
	_, err = other.GetIssuerPlanWithContext(ctx, v.Name)
	require.NoError(t, err)
	assertRefusal := func(e error, status int) {
		t.Helper()
		var refusal *IssuerAdminError
		require.ErrorAs(t, e, &refusal)
		require.Equal(t, status, refusal.HTTPStatus)
	}
	_, err = other.ImportIssuerPlanWithContext(ctx, v.ID, in)
	assertRefusal(err, http.StatusConflict)
	start = time.Now()
	review := importPlan()
	measure("import")
	altered := in
	proof.Readings[0].Report[0] ^= 1
	altered.Continuity = marshal(d)
	proof.Readings[0].Report[0] ^= 1
	_, err = admin.ImportIssuerPlanWithContext(ctx, v.ID, altered)
	require.Error(t, err)
	require.Equal(t, "review", review.State)
	again, e := admin.ImportIssuerPlanWithContext(ctx, v.ID, in)
	require.NoError(t, e)
	require.Equal(t, review.Fingerprint, again.Fingerprint)
	approval := authority.IssuerPlanApproval{Name: v.Name, Version: review.Version, Fingerprint: review.Fingerprint}
	apply := func() *authority.IssuerPlanView {
		t.Helper()
		if run == nil {
			a, e := admin.ApplyIssuerPlanWithContext(ctx, v.ID, approval)
			require.NoError(t, e)
			return a
		}
		args := []string{"--plan=E2", "--approve=" + review.Fingerprint}
		if approval.Transfer != nil {
			args = append(args, "--transfer="+file("transfer", approval.Transfer))
		}
		var a authority.IssuerPlanView
		require.NoError(t, json.Unmarshal(run("apply", args...), &a))
		return &a
	}
	_, err = other.ApplyIssuerPlanWithContext(ctx, v.ID, approval)
	// No prepared proof exists under the other actor’s candidate digest.
	assertRefusal(err, http.StatusNotFound)
	pending, e := admin.GetIssuerPlanWithContext(ctx, v.Name)
	require.NoError(t, e)
	require.Equal(t, "review", pending.State)
	start = time.Now()
	staged := apply()
	measure("draft")
	require.Equal(t, "approved", staged.State)
	require.NotEmpty(t, staged.DraftCRL)
	raw, err := hex.DecodeString(staged.Authorization)
	require.NoError(t, err)
	x := registry.ContinuityTransfer{Candidate: proof.Candidate, Authorization: registry.Digest(raw), Exclusion: sha256.Sum256(staged.DraftCRL)}
	for _, issuer := range staged.After.Issuers {
		if issuer.Generation == v.ID {
			x.Target.Generation = v.ID
			x.Target.Version, err = issuerDigest(issuer.Version)
			require.NoError(t, err)
			x.Target.Chain, err = issuerDigest(issuer.Chain)
			require.NoError(t, err)
		}
	}
	require.Equal(t, v.ID, x.Target.Generation)
	// The approved draft does not convey name ownership. Registering the
	// exact target through the ordinary path must still be refused here.
	reserved, e := s.LookupPlan(v.Name)
	require.NoError(t, e)
	var intent planIntent
	require.NoError(t, json.Unmarshal([]byte(reserved.Request.Payload), &intent))
	require.NotZero(t, intent.Key)
	_, err = s.RegisterPath(v.ID, intent.Key, req.Anchor, req.Intermediates, time.Now())
	require.ErrorIs(t, err, registry.ErrConflict)
	approval.Transfer = marshal(x)
	_, err = admin.ApplyIssuerPlanWithContext(ctx, v.ID, approval)
	require.Error(t, err)
	got, err := s.CurrentRevision()
	require.NoError(t, err)
	require.Equal(t, head, got)
	var previous registry.ContinuityReading
	if req.Mode == registry.ContinuousList {
		// The successor is the new publisher for both populations.
		_, e := composite.VerifyIssuerCRL(child.Raw, staged.DraftCRL, req.IDP, time.Now())
		require.NoError(t, e)
		_, e = composite.VerifyIssuerCRL(child.Raw, prior, req.IDP, time.Now())
		require.Error(t, e)
		previous = proof.Readings[0]
		previous.Accepted, previous.Rejected = sha256.Sum256(staged.DraftCRL), sha256.Sum256(prior)
		previous.Report = sha256.Sum256(marshal(previous))
	} else {
		previous = oldRead(staged.DraftCRL)
	}
	x.Readings = []registry.ContinuityReading{previous, newRead(staged.DraftCRL)}
	approval.Transfer = marshal(x)
	start = time.Now()
	result := apply()
	measure("activate")
	require.Equal(t, "committed", result.State)
	require.True(t, result.Adopted)
	// Both paths remain valid for idempotent archiving after the transfer.
	for _, path := range []registry.Path{req.Source, x.Target} {
		archived, e := s.LoadPath(path)
		require.NoError(t, e)
		if path == x.Target {
			require.Equal(t, intent.Key, archived.KeyRef)
			require.Equal(t, req.Anchor, sha256.Sum256(archived.DER[0]))
			require.Equal(t, req.Intermediates, archived.DER[1:])
		}
		registered, e := s.RegisterPath(path.Generation, archived.KeyRef, sha256.Sum256(archived.DER[0]), archived.DER[1:], time.Now())
		require.NoError(t, e)
		require.Equal(t, path, registered)
	}
	replay, e := admin.ApplyIssuerPlanWithContext(ctx, v.ID, approval)
	require.NoError(t, e)
	require.Equal(t, result.Candidate, replay.Candidate)
	x.Readings[0].Report[0] ^= 1
	approval.Transfer = marshal(x)
	_, e = admin.ApplyIssuerPlanWithContext(ctx, v.ID, approval)
	require.Error(t, e)
	start = time.Now()
	issued := native.issue(t, "after.example", false, v.ID, http.StatusCreated)
	measure("issue_after")
	require.NoError(t, issued.cert.CheckSignatureFrom(child))
	require.Error(t, issued.cert.CheckSignatureFrom(old.issuer))
	require.Error(t, old.cert.CheckSignatureFrom(child))
	require.NoError(t, old.cert.CheckSignatureFrom(old.issuer))
	bad := authority.IssuerPlanRequest{Name: "ambiguous", Action: "restrict", From: v.Intent.Subject, Retain: "none"}
	_, err = admin.CreateIssuerPlanWithContext(ctx, bad)
	require.Error(t, err)
	start = time.Now()
	native.revoke(t, old)
	measure("revoke")
	start = time.Now()
	require.NoError(t, instance.auth.ScopedLists().Publish(ctx, source.CRLScope))
	measure("publish")
	signerCert := old.issuer
	if req.Mode == registry.ContinuousList {
		signerCert = child
	}
	rawList := native.readList(t, transitionIssuer{cert: signerCert, url: oldURL})
	list, e := x509.ParseRevocationList(rawList)
	require.NoError(t, e)
	require.Len(t, list.RevokedCertificateEntries, 1)
	require.Zero(t, list.RevokedCertificateEntries[0].SerialNumber.Cmp(old.cert.SerialNumber))
	require.NoError(t, instance.Stop())
	require.NoError(t, owned.Close())
	fresh, e := LoadIssuerService(ctx, f.cfg, f.filename)
	require.NoError(t, e)
	t.Cleanup(func() { require.NoError(t, fresh.Close()) })
	next, e := New(f.cfg, WithQuiet(true), WithIssuerService(fresh.Service()))
	require.NoError(t, e)
	t.Cleanup(func() { require.NoError(t, next.Stop()) })
	l, e := net.Listen("tcp", f.cfg.Address)
	require.NoError(t, e)
	roots := serveBudgetListener(t, next, next.srv, l)
	root, e := authority.LoadServiceTLSRoot(f.cfg.ServiceTLS.Root)
	require.NoError(t, e)
	roots.AddCert(root)
	plain, e := net.Listen("tcp", f.cfg.InsecureAddress)
	require.NoError(t, e)
	serveBudgetListener(t, next, next.insecureSrv, plain)
	resumed := newTransitionClient(t, f.cfg, roots, f.signer)
	resumed.issue(t, "restart.example", false, v.ID, http.StatusCreated)
	require.Equal(t, rawList, resumed.readList(t, transitionIssuer{cert: signerCert, url: oldURL}))
}

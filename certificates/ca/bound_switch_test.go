// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/issuers"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
)

func registerNextIssuer(t *testing.T, s *registry.Store, location string) (registry.IssuerSpec, issuers.Source, []byte) {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	now := time.Now().UTC().Truncate(time.Second)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(13), Subject: pkix.Name{CommonName: "Next list owner"},
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(48 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	_, alg, err := decision.ParseSingleSigner(cert.RawSubjectPublicKeyInfo)
	require.NoError(t, err)
	local := filepath.Join(t.TempDir(), "third.pem")
	pass := []byte(rand.Text())
	t.Cleanup(func() { clear(pass) })
	_, err = pemutil.Serialize(key, pemutil.WithPKCS8(true), pemutil.WithPassword(pass), pemutil.ToFile(local, 0600))
	require.NoError(t, err)
	source := issuers.Local(alg, local, pass)
	pin := sha256.Sum256(der)
	require.NoError(t, s.PinAnchor(der, pin, now))
	path, err := s.RegisterPath(uuid.New(), source.Reference(), pin, nil, now)
	require.NoError(t, err)
	ref, err := s.RegisterCRLScope(registry.CRLScope{Owner: path, IDP: location})
	require.NoError(t, err)
	return registry.IssuerSpec{Path: path, Profile: alg, KeyRef: source.Reference(), State: decision.Active, CRLScope: ref}, source, der
}

func listenerCatalog(t *testing.T, s *registry.Store, specs []registry.IssuerSpec, sources []issuers.Source) *issuers.Catalog {
	t.Helper()
	var handles []*issuers.Handle
	for i, v := range specs {
		h, err := issuers.Open(s, v.Path, sources[i], time.Now())
		require.NoError(t, err)
		handles = append(handles, h)
	}
	cat, err := issuers.NewCatalog(handles, []identity.PublicKey{}, 16)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, cat.Close()) })
	return cat
}

func listenerRules(specs []registry.IssuerSpec) authority.IssuerPolicies {
	rules := authority.IssuerPolicies{LifetimeSeconds: 3600}
	for _, v := range specs {
		row := decision.Policy{
			Scope:  decision.Scope{Generation: v.Path.Generation, Protocol: decision.Publisher, Provisioner: "crl", Population: "all", Signer: v.Profile},
			Issuer: decision.Rights{PublishCRL: decision.Allow}, CRLSigning: decision.Permitted,
		}
		rules.Publication = append(rules.Publication, authority.ListPolicy{Scope: v.CRLScope, Policy: row})
	}
	return rules
}

func (f issuerListenerFixture) changeListener(t *testing.T, spec registry.RevisionSpec, rules authority.IssuerPolicies, sources []issuers.Source, publish registry.Digest) (authority.IssuerCandidate, authority.RevisionPermit) {
	t.Helper()
	c, p := f.prepareListener(t, spec, rules, sources)
	r := f.service.Runtime()
	if publish != (registry.Digest{}) {
		require.NoError(t, r.Prepublish(t.Context(), p, c, publish))
	}
	p.Action = authority.ChangeRevision
	_, err := r.Activate(t.Context(), p, c)
	require.NoError(t, err)
	return c, p
}

func (f issuerListenerFixture) prepareListener(t *testing.T, spec registry.RevisionSpec, rules authority.IssuerPolicies, sources []issuers.Source) (authority.IssuerCandidate, authority.RevisionPermit) {
	t.Helper()
	s := f.store
	head, err := s.CurrentRevision()
	require.NoError(t, err)
	policy, err := rules.Digest(time.Now())
	require.NoError(t, err)
	q := registry.Proposal{
		Expected: head.Number, Previous: head.Candidate, Authority: s.AuthorityID(), Epoch: s.Epoch(), Policy: policy,
		Approval: sha256.Sum256([]byte(uuid.NewString())), Participants: []uuid.UUID{f.config.Site.Domain}, Spec: spec,
	}
	ref, err := s.PrepareRevision(q, time.Now())
	require.NoError(t, err)
	c := authority.IssuerCandidate{
		Keys: listenerCatalog(t, s, spec.Issuers, sources), Policies: rules,
		Activation: registry.Activation{Candidate: ref, Expected: head, Epoch: q.Epoch, Authority: q.Authority, Policy: policy, Approval: q.Approval, OtherRoles: []identity.PublicKey{}},
	}
	p := authority.RevisionPermit{Action: authority.PublishCandidate, Approval: q.Approval, Candidate: ref, Expected: head, Epoch: q.Epoch}
	return c, p
}

func (f issuerListenerFixture) switchOrderIssuer(t *testing.T, provisioner string) registry.Assignment {
	t.Helper()
	current, err := f.store.LoadProposal(f.assignment.Revision.Candidate)
	require.NoError(t, err)
	next, source, _ := registerNextIssuer(t, f.store, f.url+"-next")
	spec := current.Spec
	spec.Issuers = append(spec.Issuers, next)
	for i, b := range spec.Bindings {
		if b.Protocol == registry.ACME && b.Provisioner == provisioner {
			spec.Bindings[i].Fixed = next.Path.Generation
		}
	}
	c, _ := f.changeListener(t, spec, listenerRules(spec.Issuers), []issuers.Source{f.source, source}, next.CRLScope)
	head, err := f.store.CurrentRevision()
	require.NoError(t, err)
	return registry.Assignment{
		Authority: f.store.AuthorityID(), Epoch: f.store.Epoch(), Revision: head, Path: next.Path, Policy: c.Activation.Policy,
	}
}

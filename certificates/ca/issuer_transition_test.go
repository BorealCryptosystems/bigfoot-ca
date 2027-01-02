// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"net/http"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/issuers"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
)

type transitionIssuer struct {
	parent, cert *x509.Certificate
	parentCRL    []byte
	source       issuers.Source
	url          string
	spec         registry.IssuerSpec
}

func transitionKey(t *testing.T, pq bool) crypto.Signer {
	t.Helper()
	if pq {
		k, err := mldsa.GenerateKey(mldsa.MLDSA65())
		require.NoError(t, err)
		return k
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return k
}

// Only the intermediate key enters the online catalog. The independent
// parent publishes evidence for the intermediate before the service starts.
func makeTransitionIssuer(t *testing.T, name, addr string, pq bool) transitionIssuer {
	t.Helper()
	return transitionIssuerWithKeys(t, name, addr, transitionKey(t, pq), transitionKey(t, pq))
}

func transitionIssuerWithKeys(t *testing.T, name, addr string, parent, key crypto.Signer) transitionIssuer {
	t.Helper()
	return transitionIssuerWithValidity(t, name, addr, parent, key, 72*time.Hour, time.Hour)
}

func transitionIssuerWithValidity(t *testing.T, name, addr string, parent, key crypto.Signer, lifetime, parentEvidence time.Duration) transitionIssuer {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	issue := func(cn string, n int64, issuer *x509.Certificate, subject crypto.Signer) *x509.Certificate {
		t.Helper()
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(n), Subject: pkix.Name{CommonName: cn},
			IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(lifetime),
		}
		if issuer == nil {
			issuer = tmpl
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, issuer, subject.Public(), parent)
		require.NoError(t, err)
		out, err := x509.ParseCertificate(der)
		require.NoError(t, err)
		return out
	}
	root := issue(name+" offline root", 1, nil, parent)
	cert := issue(name, 2, root, key)
	require.NoError(t, cert.CheckSignatureFrom(root))
	crl, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: big.NewInt(1), ThisUpdate: now, NextUpdate: now.Add(parentEvidence),
	}, root, parent)
	require.NoError(t, err)
	_, alg, err := decision.ParseSingleSigner(cert.RawSubjectPublicKeyInfo)
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "issuer.pem")
	pass := []byte(rand.Text())
	t.Cleanup(func() { clear(pass) })
	_, err = pemutil.Serialize(key, pemutil.WithPKCS8(true), pemutil.WithPassword(pass), pemutil.ToFile(path, 0600))
	require.NoError(t, err)
	source := issuers.Local(alg, path, pass)
	return transitionIssuer{
		parent: root, cert: cert, parentCRL: crl, source: source, url: "http://" + addr + "/crl/" + name,
		spec: registry.IssuerSpec{Profile: alg, State: decision.Active, KeyRef: source.Reference()},
	}
}

func (e *transitionIssuer) register(t *testing.T, s *registry.Store) {
	t.Helper()
	e.registerWithFreshness(t, s, 3600)
}

func (e *transitionIssuer) registerWithFreshness(t *testing.T, s *registry.Store, seconds uint64) {
	t.Helper()
	pin := sha256.Sum256(e.parent.Raw)
	require.NoError(t, s.PinAnchor(e.parent.Raw, pin, time.Now()))
	path, err := s.RegisterPath(uuid.New(), e.source.Reference(), pin, [][]byte{e.cert.Raw}, time.Now())
	require.NoError(t, err)
	require.NoError(t, s.RecordParent(path, e.parentCRL, time.Now(), seconds))
	ref, err := s.RegisterCRLScope(registry.CRLScope{Owner: path, IDP: e.url})
	require.NoError(t, err)
	e.spec.MaxAgeSeconds = seconds
	e.spec.Path = path
	e.spec.CRLScope = ref
}

func (e transitionIssuer) checkParent(t *testing.T, s *registry.Store) {
	t.Helper()
	status, der, err := s.ParentStatus(e.spec.Path)
	require.NoError(t, err)
	require.False(t, status.Revoked)
	require.True(t, status.Fresh(time.Now()))
	require.Equal(t, e.parentCRL, der)
	chain, err := s.LoadPath(e.spec.Path)
	require.NoError(t, err)
	require.Equal(t, [][]byte{e.parent.Raw, e.cert.Raw}, chain.DER)
}

func transitionSite(t *testing.T, first transitionIssuer) issuerListenerFixture {
	t.Helper()
	home := filepath.Join(t.TempDir(), "registry")
	site, err := registry.Begin(home, registry.Bolt, first.source.Reference(), sha256.Sum256(first.cert.Raw))
	require.NoError(t, err)
	csr, err := first.source.CreateCSR(first.cert.RawSubject, first.cert.RawSubjectPublicKeyInfo)
	require.NoError(t, err)
	cfg, err := registry.Resume(home, site, csr, first.source.CheckPossession)
	require.NoError(t, err)
	return issuerListenerFixture{home: home, config: cfg}
}

// The cut cancels the real local reader after the signed DER was staged.
// No alternate CRL, signing service or response is injected.
func (f *issuerListenerFixture) openTransition(t *testing.T, cfg *config.Config, cut *atomic.Bool) *registry.Guard {
	t.Helper()
	s, err := registry.Open(f.home, f.config)
	require.NoError(t, err)
	f.closeTransition = sync.OnceFunc(func() {
		if err := s.Close(); err != nil && !errors.Is(err, registry.ErrClosed) {
			t.Error(err)
		}
	})
	t.Cleanup(f.closeTransition)
	guard, err := registry.NewGuard([]*registry.Store{s}, 300*time.Second, 32)
	require.NoError(t, err)
	if f.listLifetime == 0 {
		f.listLifetime = time.Hour
	}
	service, err := NewIssuerService(cfg, s, guard, f.listLifetime)
	require.NoError(t, err)
	if cut != nil {
		require.NoError(t, service.Runtime().Close())
		service.runtime, err = authority.NewIssuerRuntime(s, guard, f.listLifetime, func(x *authority.ScopedLists, urls []string) (authority.ReadList, error) {
			read, err := service.bind(x, urls)
			if err != nil {
				return nil, err
			}
			return func(ctx context.Context, url string) ([]byte, error) {
				if cut.CompareAndSwap(true, false) {
					canceled, cancel := context.WithCancel(ctx)
					cancel()
					return read(canceled, url)
				}
				return read(ctx, url)
			}, nil
		})
		require.NoError(t, err)
	}
	t.Cleanup(func() { require.NoError(t, service.Runtime().Close()) })
	f.store = s
	f.service = service
	return guard
}

func (f issuerListenerFixture) transition(t *testing.T, active []transitionIssuer, publish registry.Digest) (authority.IssuerCandidate, authority.RevisionPermit) {
	t.Helper()
	return f.transitionRights(t, active, publish, decision.Rights{Issue: decision.Allow})
}

func (f issuerListenerFixture) transitionRights(t *testing.T, active []transitionIssuer, publish registry.Digest, rights decision.Rights, subjects ...decision.Algorithm) (authority.IssuerCandidate, authority.RevisionPermit) {
	t.Helper()
	return f.transitionPolicy(t, active, publish, rights, false, 0, subjects...)
}

func (f issuerListenerFixture) transitionPolicy(t *testing.T, active []transitionIssuer, publish registry.Digest,
	rights decision.Rights, fixed bool, grace int64, subjects ...decision.Algorithm,
) (authority.IssuerCandidate, authority.RevisionPermit) {
	t.Helper()
	var spec registry.RevisionSpec
	var sources []issuers.Source
	var allowed []uuid.UUID
	for _, e := range active {
		spec.Issuers = append(spec.Issuers, e.spec)
		sources = append(sources, e.source)
		if e.spec.State == decision.Active {
			allowed = append(allowed, e.spec.Path.Generation)
		}
	}
	spec.Bindings = []registry.IssuerBinding{
		{Protocol: registry.Native, Provisioner: transitionID, Allowed: allowed, Default: allowed[len(allowed)-1]},
		{Protocol: registry.ACME, Provisioner: boundProvisioner, Fixed: allowed[0]},
	}
	if fixed {
		spec.Bindings[0] = registry.IssuerBinding{
			Protocol: registry.Native, Provisioner: transitionID, Fixed: allowed[len(allowed)-1],
		}
	}
	population := f.population
	if population == "" {
		population = "all"
	}
	spec.Bindings[0].Population = f.population
	rules := listenerRules(spec.Issuers)
	if f.listLifetime != 0 {
		rules.LifetimeSeconds = uint64(f.listLifetime / time.Second)
	}
	mask, ok := decision.ExtendedUsages([]x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth})
	require.True(t, ok)
	for _, e := range active {
		scope := decision.Scope{
			Generation: e.spec.Path.Generation, Signer: e.spec.Profile, Protocol: decision.Native, Provisioner: transitionID, Population: population,
			Subject: decision.Profile{Algorithm: e.spec.Profile, Usage: x509.KeyUsageDigitalSignature, Extended: mask},
		}
		grant := decision.Policy{
			Scope: scope, Global: rights, CertificateSigning: decision.Permitted,
			GraceSeconds: grace, MaxGraceSeconds: grace,
		}
		if e.spec.State == decision.Active {
			rules.Certificates = append(rules.Certificates, grant)
			for _, subject := range subjects {
				if subject == scope.Subject.Algorithm {
					continue
				}
				additional := grant
				additional.Scope.Subject.Algorithm = subject
				rules.Certificates = append(rules.Certificates, additional)
			}
		}
		revoke := decision.Policy{Scope: scope, Global: decision.Rights{Revoke: decision.Allow, Issue: decision.Deny}}
		rules.Revocation = append(rules.Revocation, authority.RevocationGrant{Policy: revoke, Token: true})
		retained := append(append([]decision.Algorithm{}, subjects...), f.revocationSubjects...)
		seen := map[decision.Algorithm]bool{scope.Subject.Algorithm: true}
		for _, subject := range retained {
			if seen[subject] {
				continue
			}
			seen[subject] = true
			additional := revoke
			additional.Scope.Subject.Algorithm = subject
			rules.Revocation = append(rules.Revocation, authority.RevocationGrant{Policy: additional, Token: true})
		}
	}
	return f.changeListener(t, spec, rules, sources, publish)
}

func reuseListener(t *testing.T, addr string) net.Listener {
	t.Helper()
	listener, err := net.Listen("tcp4", addr)
	require.NoError(t, err)
	t.Cleanup(func() {
		if err := listener.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			t.Error(err)
		}
	})
	return listener
}

func TestIssuerTransitionBetweenPQProfiles(t *testing.T) {
	cfg := budgetAuthorityConfig(t)
	native, acme, public := budgetListener(t), budgetListener(t), budgetListener(t)
	cfg.Address = native.Addr().String()
	cfg.InsecureAddress = public.Addr().String()
	cfg.CRL = &config.CRLConfig{Enabled: true, CacheDuration: &provisioner.Duration{Duration: time.Hour}}
	require.Equal(t, boundProvisioner, enableBoundOrders(t, cfg, acme))
	signer := transitionSigner(t, cfg)
	first := makeTransitionIssuer(t, "one", cfg.InsecureAddress, true)
	f := transitionSite(t, first)
	f.openTransition(t, cfg, nil)
	id := f.store.AuthorityID()
	first.register(t, f.store)
	f.transition(t, []transitionIssuer{first}, first.spec.CRLScope)
	instance, err := New(cfg, WithQuiet(true), WithLocalStoreInitialization(true), WithIssuerService(f.service))
	require.NoError(t, err)
	roots := serveBudgetListener(t, instance, instance.srv, native)
	serveBudgetListener(t, instance, instance.acmeSrv, acme)
	serveBudgetListener(t, instance, instance.insecureSrv, public)
	client := newTransitionClient(t, cfg, roots, signer)
	initial := client.issue(t, "first.example", true, uuid.Nil, http.StatusCreated)
	initial.receipt(t, f.store, first)

	// Keep the subject profile fixed while replacing both signing keys.
	parent, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)
	sub, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)
	next := transitionIssuerWithKeys(t, "two", cfg.InsecureAddress, parent, sub)
	next.register(t, f.store)
	require.NotEqual(t, first.spec.Profile, next.spec.Profile)
	first.spec.State = decision.RevocationOnly
	f.transitionRights(t, []transitionIssuer{first, next}, next.spec.CRLScope, decision.Rights{Issue: decision.Allow}, first.spec.Profile)
	renewed := client.issue(t, "second.example", true, uuid.Nil, http.StatusCreated)
	renewed.receipt(t, f.store, next)
	client.issue(t, "previous.example", true, first.spec.Path.Generation, http.StatusForbidden)
	for i, path := range []transitionIssuer{first, next} {
		issued := []observedLeaf{initial, renewed}[i]
		require.Equal(t, path.cert.Raw, issued.issuer.Raw)
		require.NoError(t, issued.cert.CheckSignatureFrom(path.cert))
		require.NoError(t, path.cert.CheckSignatureFrom(path.parent))
		require.NoError(t, path.parent.CheckSignatureFrom(path.parent))
		require.NotEmpty(t, client.readList(t, path))
	}
	require.Equal(t, id, f.store.AuthorityID())
}

func TestIssuerTransitionWitness(t *testing.T) {
	runIssuerTransitionWitness(t, "")
}

func TestIssuerTransitionNamedPopulation(t *testing.T) {
	runIssuerTransitionWitness(t, "vpn")
}

func runIssuerTransitionWitness(t *testing.T, population string) {
	cfg := budgetAuthorityConfig(t)
	native, acme, public := budgetListener(t), budgetListener(t), budgetListener(t)
	cfg.Address = native.Addr().String()
	cfg.InsecureAddress = public.Addr().String()
	cfg.CRL = &config.CRLConfig{Enabled: true, CacheDuration: &provisioner.Duration{Duration: time.Hour}}
	require.Equal(t, boundProvisioner, enableBoundOrders(t, cfg, acme))
	signer := transitionSigner(t, cfg)
	first := makeTransitionIssuer(t, "one", cfg.InsecureAddress, false)
	f := transitionSite(t, first)
	f.population = population
	var cut atomic.Bool
	guard := f.openTransition(t, cfg, &cut)
	id := f.store.AuthorityID()
	require.NotEqual(t, uuid.Nil, id)
	first.register(t, f.store)
	initial, _ := f.transition(t, []transitionIssuer{first}, first.spec.CRLScope)
	head, err := f.store.CurrentRevision()
	require.NoError(t, err)
	original := registry.Assignment{
		Authority: id, Epoch: f.store.Epoch(), Revision: head,
		Path: first.spec.Path, Policy: initial.Activation.Policy,
	}
	instance, err := New(cfg, WithQuiet(true), WithLocalStoreInitialization(true), WithIssuerService(f.service))
	require.NoError(t, err)
	roots := serveBudgetListener(t, instance, instance.srv, native)
	serveBudgetListener(t, instance, instance.acmeSrv, acme)
	serveBudgetListener(t, instance, instance.insecureSrv, public)
	a := newTransitionClient(t, cfg, roots, signer)
	b := newTransitionClient(t, cfg, roots, signer)
	f1 := a.issue(t, "first.example", false, uuid.Nil, http.StatusCreated)
	f1.receipt(t, f.store, first)
	issued, err := f.store.Issuance(f1.id)
	require.NoError(t, err)
	require.Equal(t, population, issued.Request.Assignment.Population)
	order := newBoundOrder(t, instance)
	order.check(t, instance, original)
	before := a.readList(t, first)
	require.Equal(t, before, b.readList(t, first))

	third := makeTransitionIssuer(t, "three", cfg.InsecureAddress, true)
	third.register(t, f.store)
	active, _ := f.transition(t, []transitionIssuer{first, third}, third.spec.CRLScope)
	order.check(t, instance, original)
	f3 := b.issue(t, "third.example", true, uuid.Nil, http.StatusCreated)
	require.NotEqual(t, f1.id, f3.id)
	require.NotZero(t, f1.cert.SerialNumber.Cmp(f3.cert.SerialNumber))
	f3.receipt(t, f.store, third)
	independent := a.readList(t, third)
	for _, client := range []transitionClient{a, b} {
		require.Equal(t, before, f1.check(t, client, first, third, false))
		require.Equal(t, independent, f3.check(t, client, third, first, false))
	}
	h1, err := f.store.CRLStatus(first.spec.CRLScope)
	require.NoError(t, err)
	h3, err := f.store.CRLStatus(third.spec.CRLScope)
	require.NoError(t, err)
	for _, v := range []struct {
		der    []byte
		number string
	}{{before, h1.Published.Number}, {independent, h3.Published.Number}} {
		list, err := x509.ParseRevocationList(v.der)
		require.NoError(t, err)
		require.NotNil(t, list.Number)
		require.Equal(t, v.number, list.Number.String())
	}
	require.Equal(t, registry.Digest(sha256.Sum256(before)), h1.Published.Fingerprint)
	require.Equal(t, registry.Digest(sha256.Sum256(independent)), h3.Published.Fingerprint)
	control := a.issue(t, "control.example", false, first.spec.Path.Generation, http.StatusCreated)
	control.receipt(t, f.store, first)
	t.Log("Both clients verified the two chains and CRLs. Explicit selection of the first issuer succeeded.")
	f.checkRestriction(t, active, first)
	first.spec.State = decision.RevocationOnly
	installed, permit := f.transition(t, []transitionIssuer{first, third}, registry.Digest{})
	state, err := f.store.IssuerState(first.spec.Path.Generation)
	require.NoError(t, err)
	require.Equal(t, decision.RevocationOnly, state)
	checkNoEffect := func(attempt func()) {
		t.Helper()
		beforeFirst := f.inventory(t, guard, first, f1, control)
		beforeThird := f.inventory(t, guard, third, f3)
		attempt()
		require.Equal(t, beforeFirst, f.inventory(t, guard, first, f1, control))
		require.Equal(t, beforeThird, f.inventory(t, guard, third, f3))
	}
	checkNoEffect(func() {
		a.issue(t, "blocked.example", false, first.spec.Path.Generation, http.StatusForbidden)
	})
	checkNoEffect(func() { order.checkFinalizeRefused(t) })
	order.check(t, instance, original)
	a.revoke(t, f1)
	revoked, err := f.store.Revocation(f1.id)
	require.NoError(t, err)
	require.Equal(t, first.spec.CRLScope, revoked.Scope)
	_, err = f.store.Revocation(f3.id)
	require.ErrorIs(t, err, registry.ErrMissing)

	cut.Store(true)
	err = instance.auth.ScopedLists().Publish(t.Context(), first.spec.CRLScope)
	require.ErrorIs(t, err, registry.ErrUncertain)
	require.ErrorIs(t, err, context.Canceled)
	require.False(t, cut.Load())
	staged, err := f.store.CRLStatus(first.spec.CRLScope)
	require.NoError(t, err)
	require.NotNil(t, staged.Pending)
	require.NotZero(t, staged.Staged)
	require.Equal(t, h1.Published, staged.Published)
	require.Equal(t, h1.Sequence+1, staged.Sequence)
	require.Equal(t, revoked.Sequence, staged.Sequence)
	next, err := h1.NextNumber()
	require.NoError(t, err)
	require.Equal(t, next, staged.Pending.Number)
	t.Log("Revocation persisted. Publication read-back was canceled before confirmation.")
	require.NoError(t, instance.Stop())
	a.http.CloseIdleConnections()
	b.http.CloseIdleConnections()
	require.NoError(t, f.service.Runtime().Close())
	require.NoError(t, f.store.Close())

	guard = f.openTransition(t, cfg, nil)
	require.Equal(t, id, f.store.AuthorityID())
	current, err := f.store.CurrentRevision()
	require.NoError(t, err)
	require.Equal(t, installed.Activation.Candidate, current.Candidate)
	installed.Activation.Expected = current
	installed.Keys = listenerCatalog(t, f.store, []registry.IssuerSpec{first.spec, third.spec}, []issuers.Source{first.source, third.source})
	permit.Expected = current
	permit.Action = authority.ReopenRevision
	runtime := f.service.Runtime()
	_, err = runtime.Reopen(t.Context(), permit, installed)
	require.ErrorIs(t, err, registry.ErrConflict)
	_, err = runtime.Current()
	require.ErrorIs(t, err, registry.ErrMissing)
	premature, err := New(cfg, WithQuiet(true), WithIssuerService(f.service))
	require.ErrorIs(t, err, registry.ErrMissing)
	require.Nil(t, premature)
	permit.Action = authority.RepairPublication
	require.NoError(t, runtime.Repair(t.Context(), permit, installed))
	permit.Action = authority.ReopenRevision
	_, err = runtime.Reopen(t.Context(), permit, installed)
	require.NoError(t, err)
	resumed, err := New(cfg, WithQuiet(true), WithIssuerService(f.service))
	require.NoError(t, err)
	serveBudgetListener(t, resumed, resumed.srv, reuseListener(t, cfg.Address))
	serveBudgetListener(t, resumed, resumed.acmeSrv, reuseListener(t, cfg.ACMEAddress))
	serveBudgetListener(t, resumed, resumed.insecureSrv, reuseListener(t, cfg.InsecureAddress))
	order.reopen(t, resumed, original)
	checkNoEffect(func() { order.checkFinalizeRefused(t) })
	order.check(t, resumed, original)
	checkNoEffect(func() {
		b.issue(t, "still-blocked.example", false, first.spec.Path.Generation, http.StatusForbidden)
	})
	after, err := f.store.CRLStatus(first.spec.CRLScope)
	require.NoError(t, err)
	require.Nil(t, after.Pending)
	require.Equal(t, staged.Sequence, after.Sequence)
	require.Equal(t, staged.Reserved, after.Reserved)
	require.Equal(t, staged.Decisions, after.Decisions)
	recovered, err := f.store.Revocation(f1.id)
	require.NoError(t, err)
	require.Equal(t, revoked, recovered)
	_, err = f.store.Revocation(f3.id)
	require.ErrorIs(t, err, registry.ErrMissing)
	require.Equal(t, staged.Pending.Number, after.Published.Number)
	require.Equal(t, staged.Staged, after.Published.Fingerprint)
	require.Equal(t, revoked.Sequence, after.Published.Covered)
	require.NoError(t, f.store.CheckPublicationEvidence(first.spec.CRLScope))
	require.NoError(t, f.store.CheckPublicationEvidence(third.spec.CRLScope))
	f1.receipt(t, f.store, first)
	f3.receipt(t, f.store, third)
	first.checkParent(t, f.store)
	third.checkParent(t, f.store)
	newLeaf := a.issue(t, "after.example", true, uuid.Nil, http.StatusCreated)
	newLeaf.receipt(t, f.store, third)
	require.NotEqual(t, f3.id, newLeaf.id)
	for _, client := range []transitionClient{a, b} {
		currentDER := f1.check(t, client, first, third, true)
		list, err := x509.ParseRevocationList(currentDER)
		require.NoError(t, err)
		require.NotNil(t, list.Number)
		require.Equal(t, after.Published.Number, list.Number.String())
		require.False(t, bytes.Equal(before, currentDER))
		require.Equal(t, staged.Staged, registry.Digest(sha256.Sum256(currentDER)))
		require.Equal(t, independent, f3.check(t, client, third, first, false))
		require.Equal(t, independent, newLeaf.check(t, client, third, first, false))
	}
	unchanged, err := f.store.CRLStatus(third.spec.CRLScope)
	require.NoError(t, err)
	require.Equal(t, h3, unchanged)
	t.Logf("Two clients confirmed the first CRL advanced from %s to %s with the original signed bytes. The second CRL stayed at %s.", h1.Published.Number, after.Published.Number, h3.Published.Number)
	require.Equal(t, id, f.store.AuthorityID())
}

// Every reservation is indexed by publication in the same transaction as
// its serial. Ask for one extra entry so that a new pending reservation is
// detected even if it did not produce a receipt or invoke a signer.
type transitionInventory struct {
	list         registry.CRLStatus
	reservations []registry.Reservation
	effects      []registry.Observation
}

func (f issuerListenerFixture) inventory(t *testing.T, guard *registry.Guard, e transitionIssuer, expected ...observedLeaf) transitionInventory {
	t.Helper()
	scope := e.spec.CRLScope
	list, err := f.store.CRLStatus(scope)
	require.NoError(t, err)
	ids, count, err := f.store.Entries(registry.ByPublication(scope), 0, len(expected)+1)
	require.NoError(t, err)
	require.Equal(t, uint64(len(expected)), count)
	require.Len(t, ids, len(expected))
	result := transitionInventory{list: list}
	for i, leaf := range expected {
		require.Equal(t, leaf.id, ids[i])
		leaf.receipt(t, f.store, e)
		v, err := f.store.Resolve(leaf.cert.SerialNumber.String(), e.spec.Path.Generation)
		require.NoError(t, err)
		require.Equal(t, ids[i], v.ID)
		effect, err := guard.Observe(f.store, ids[i])
		require.NoError(t, err)
		require.Equal(t, registry.EffectIssued, effect.State)
		require.Equal(t, registry.Digest(sha256.Sum256(leaf.cert.Raw)), effect.Fingerprint)
		result.reservations = append(result.reservations, v)
		result.effects = append(result.effects, effect)
	}
	return result
}

// An inactive generation cannot legally remain in an issuance binding.
// Isolate the state change at both the configuration and policy boundaries
// instead of inferring the reason from the deliberately generic HTTP 403.
func (f issuerListenerFixture) checkRestriction(t *testing.T, active authority.IssuerCandidate, first transitionIssuer) {
	t.Helper()
	q, err := f.store.LoadProposal(active.Activation.Candidate)
	require.NoError(t, err)
	require.NoError(t, registry.ValidateRevisionSpec(q.Spec))
	require.Equal(t, first.spec, q.Spec.Issuers[0])
	require.Len(t, q.Spec.Bindings, 2)
	native, acme := q.Spec.Bindings[0], &q.Spec.Bindings[1]
	require.Equal(t, registry.Native, native.Protocol)
	require.Contains(t, native.Allowed, first.spec.Path.Generation)
	require.Equal(t, registry.ACME, acme.Protocol)
	// Keep ACME on the other active issuer in both configurations.
	// Only the native binding still refers to the first generation.
	require.NotEqual(t, first.spec.Path.Generation, native.Default)
	acme.Fixed = native.Default
	require.NoError(t, registry.ValidateRevisionSpec(q.Spec))
	q.Spec.Issuers[0].State = decision.RevocationOnly
	require.ErrorIs(t, registry.ValidateRevisionSpec(q.Spec), registry.ErrInvalid)

	// Check the same permission with a valid signed request and a ready
	// signer. Only the issuer state changes between evaluations.
	for _, policy := range active.Policies.Certificates {
		if policy.Scope.Generation != first.spec.Path.Generation {
			continue
		}
		req := decision.Request{
			Scope: policy.Scope, Intent: decision.Issue, Proof: decision.SignedRequest,
			Authorized: true, State: decision.Active, SigningReady: true, LeafReady: true,
			SignerKey: decision.Clear, Key: decision.Clear, Now: time.Now().UTC(),
		}
		require.True(t, decision.Evaluate(req, policy).Allowed())
		req.State = decision.RevocationOnly
		result := decision.Evaluate(req, policy)
		require.False(t, result.Allowed())
		require.Equal(t, "issuance_suspended", result.Reason)
		return
	}
	t.Fatal("original issuer has no issuance grant")
}

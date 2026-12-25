// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package issuers

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"runtime"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

type activationSite struct {
	fixture
	dir   string
	cfg   registry.Config
	store *registry.Store
	spec  registry.IssuerSpec
}

func activationSetup(t *testing.T, f fixture) *activationSite {
	t.Helper()
	dir, cfg := f.init(t)
	site := &activationSite{fixture: f, dir: dir, cfg: cfg}
	site.openSite(t)
	return site
}

func (f *activationSite) openSite(t *testing.T) {
	t.Helper()
	store, err := registry.Open(f.dir, f.cfg)
	must(t, err)
	f.store = store
	t.Cleanup(func() {
		if err := store.Close(); err != nil && !errors.Is(err, registry.ErrClosed) {
			t.Error(err)
		}
	})
}

func (f *activationSite) register(t *testing.T) {
	t.Helper()
	at := time.Now().UTC().Truncate(time.Second)
	ca := template("test offline parent", 1)
	ca.NotBefore, ca.NotAfter = at.Add(-time.Hour), at.Add(time.Hour)
	root := parent{key: ec(t)}
	raw, err := x509.CreateCertificate(rand.Reader, ca, ca, root.key.Public(), root.key)
	must(t, err)
	root.cert, err = x509.ParseCertificate(raw)
	must(t, err)
	pin := sha256.Sum256(raw)
	must(t, f.store.PinAnchor(raw, pin, at))
	sub := template("E1", 2)
	sub.NotBefore, sub.NotAfter = ca.NotBefore, ca.NotAfter
	skid := sha256.Sum256(f.spki)
	sub.SubjectKeyId = skid[:20]
	der := root.issue(t, f.fixture, sub)
	path, err := f.store.RegisterPath(uuid.New(), f.source.Reference(), pin, [][]byte{der}, at)
	must(t, err)
	must(t, f.store.RecordParent(path, root.list(t, 1, at, 0), at, 0))
	f.spec = registry.IssuerSpec{
		Path:    path,
		KeyRef:  f.source.Reference(),
		Profile: f.source.Algorithm(),
		State:   decision.Active,
	}
}

func (f *activationSite) candidate(t *testing.T, roles []identity.PublicKey, peers ...*activationSite) registry.Activation {
	t.Helper()
	rev, err := f.store.CurrentRevision()
	must(t, err)
	p := registry.Proposal{
		Authority:    f.store.AuthorityID(),
		Epoch:        f.store.Epoch(),
		Expected:     rev.Number,
		Previous:     rev.Candidate,
		Policy:       sha256.Sum256([]byte("test policy")),
		Approval:     sha256.Sum256([]byte("test approval")),
		Participants: []uuid.UUID{f.cfg.Site.Domain},
		Spec: registry.RevisionSpec{
			Issuers: []registry.IssuerSpec{f.spec},
			Bindings: []registry.IssuerBinding{{
				Protocol:    registry.Native,
				Provisioner: "test",
				Fixed:       f.spec.Path.Generation,
			}},
		},
	}
	if f.spec.State == decision.Prepared {
		p.Spec.Bindings = nil
	}
	for _, peer := range peers {
		p.Participants = append(p.Participants, peer.cfg.Site.Domain)
	}
	ref, err := f.store.PrepareRevision(p, time.Now().UTC())
	must(t, err)
	return registry.Activation{
		Candidate:  ref,
		Expected:   rev,
		Authority:  p.Authority,
		Epoch:      p.Epoch,
		Policy:     p.Policy,
		Approval:   p.Approval,
		OtherRoles: slices.Clone(roles),
	}
}

func (f *activationSite) catalog(t *testing.T, roles []identity.PublicKey) *Catalog {
	t.Helper()
	h, err := Open(f.store, f.spec.Path, f.source, time.Now().UTC())
	must(t, err)
	c, err := NewCatalog([]*Handle{h}, roles, 1+len(roles))
	must(t, err)
	t.Cleanup(func() { must(t, c.Close()) })
	return c
}

func activationGuard(t *testing.T, sites ...*activationSite) *registry.Guard {
	t.Helper()
	stores := make([]*registry.Store, len(sites))
	for i, f := range sites {
		stores[i] = f.store
	}
	g, err := registry.NewGuard(stores, 300*time.Second, 16)
	must(t, err)
	return g
}

func assertRevision(t *testing.T, store *registry.Store, want registry.Revision) {
	t.Helper()
	head, err := store.CurrentRevision()
	must(t, err)
	if head != want {
		t.Fatal("unexpected active pointer", head, want)
	}
}

func TestCatalogActivationProof(t *testing.T) {
	check := func(t *testing.T, f fixture) {
		site := activationSetup(t, f)
		site.register(t)
		g := activationGuard(t, site)
		roles := []identity.PublicKey{}
		a := site.candidate(t, roles)
		c := site.catalog(t, roles)
		ctx := t.Context()
		must(t, c.ValidateActivation(ctx, g, site.store, a))
		assertRevision(t, site.store, a.Expected)
		if err := c.CheckCurrent(ctx, g, site.store, a); err == nil {
			t.Fatal("inactive candidate admitted on cold open")
		}
		active, err := c.Activate(ctx, g, site.store, a)
		must(t, err)
		if active.Candidate != a.Candidate || active.Number != a.Expected.Number+1 {
			t.Fatal("incorrect activation receipt")
		}
		if _, err := c.Activate(ctx, g, site.store, a); !errors.Is(err, registry.ErrConflict) {
			t.Fatal("stale activation allowed", err)
		}
		assertRevision(t, site.store, active)
		must(t, c.Close())
		must(t, site.store.Close())
		site.openSite(t)
		g = activationGuard(t, site)
		a.Expected = active
		if err := c.CheckCurrent(ctx, g, site.store, a); !errors.Is(err, ErrClosed) {
			t.Fatal("previous handles reused", err)
		}
		current := site.catalog(t, roles)
		must(t, current.CheckCurrent(ctx, g, site.store, a))
		must(t, current.CheckPublisher(ctx, g, site.store, a))
		assertRevision(t, site.store, active)
	}
	t.Run("ECDSA", func(t *testing.T) { check(t, single(t, ec(t))) })
	t.Run("Ed25519", func(t *testing.T) {
		_, key, err := ed25519.GenerateKey(rand.Reader)
		must(t, err)
		check(t, single(t, key))
	})
	t.Run("MLDSA", func(t *testing.T) {
		key, err := mldsa.GenerateKey(mldsa.MLDSA65())
		must(t, err)
		check(t, single(t, key))
	})
	t.Run("SLH", func(t *testing.T) {
		key, err := slhdsa.GenerateKey(rand.Reader, slhdsa.Profiles()[1])
		must(t, err)
		check(t, single(t, key))
	})
	t.Run("composite", func(t *testing.T) { check(t, pair(t, composite.MLDSA44Ed25519, false)) })
	t.Run("softkms", func(t *testing.T) { check(t, pair(t, composite.MLDSA44Ed25519, true)) })
}

func TestCatalogActivationTwoDomains(t *testing.T) {
	left := activationSetup(t, single(t, ec(t)))
	right := activationSetup(t, single(t, ec(t)))
	left.register(t)
	right.register(t)
	g := activationGuard(t, right, left)
	roles := []identity.PublicKey{
		subjectIdentity(t, single(t, ec(t)).spki),
		subjectIdentity(t, single(t, ec(t)).spki),
	}
	ctx := t.Context()
	a := left.candidate(t, roles, right)
	c := left.catalog(t, roles)
	copyOfCatalog := *c
	other := right.catalog(t, []identity.PublicKey{})
	if !copyOfCatalog.SharesOwner(c) || other.SharesOwner(c) || c.SharesOwner(nil) || (&Catalog{}).SharesOwner(&Catalog{}) {
		t.Fatal("wrong owner identity")
	}
	// The catalog owns its own copy. A reordered inventory of the same
	// exact SPKIs is admissible. Omission and alias substitution are not.
	roles[0] = roles[1]
	slices.Reverse(a.OtherRoles)
	must(t, c.ValidateActivation(ctx, g, left.store, a))
	if err := other.ValidateActivation(ctx, g, left.store, a); !errors.Is(err, ErrConflict) {
		t.Fatal("foreign catalog", err)
	}
	for _, mutate := range []func(*registry.Activation){
		func(v *registry.Activation) { v.OtherRoles = nil },
		func(v *registry.Activation) { v.OtherRoles = v.OtherRoles[:1] },
		func(v *registry.Activation) { v.OtherRoles = []identity.PublicKey{roles[0], roles[1]} },
		func(v *registry.Activation) { v.Signers = []registry.SignerBinding{} },
		func(v *registry.Activation) { v.Approval[0] ^= 1 },
		func(v *registry.Activation) { v.Policy[0] ^= 1 },
		func(v *registry.Activation) { v.Expected.Number++ },
		func(v *registry.Activation) { v.Authority = right.store.AuthorityID() },
		func(v *registry.Activation) { v.Epoch++ },
	} {
		invalid := a
		mutate(&invalid)
		if _, err := c.Activate(ctx, g, left.store, invalid); err == nil {
			t.Fatal("invalid binding activated")
		}
		assertRevision(t, left.store, a.Expected)
	}
	onlyLeft := left.candidate(t, a.OtherRoles)
	if _, err := c.Activate(ctx, g, left.store, onlyLeft); !errors.Is(err, registry.ErrConflict) {
		t.Fatal("missing participant", err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := c.Activate(cancelled, g, left.store, a); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled activation", err)
	}
	assertRevision(t, left.store, a.Expected)
	retired, err := NewRetiredCatalog(left.store, a.OtherRoles)
	must(t, err)
	defer func() { must(t, retired.Close()) }()
	if _, err := retired.Activate(ctx, g, left.store, a); !errors.Is(err, ErrClosed) {
		t.Fatal("missing signer", err)
	}
	rightHead, err := right.store.CurrentRevision()
	must(t, err)
	active, err := c.Activate(ctx, g, left.store, a)
	must(t, err)
	assertRevision(t, left.store, active)
	assertRevision(t, right.store, rightHead)
	must(t, copyOfCatalog.Retire(left.spec.Path.Generation))
	a.Expected = active
	if err := c.CheckCurrent(ctx, g, left.store, a); !errors.Is(err, ErrClosed) {
		t.Fatal("retired signer reused", err)
	}
	if !copyOfCatalog.SharesOwner(c) {
		t.Fatal("retirement changed owner identity")
	}
}

func TestCatalogActivationAliases(t *testing.T) {
	t.Run("same issuer with two references", func(t *testing.T) {
		key := ec(t)
		left := activationSetup(t, single(t, key))
		right := activationSetup(t, single(t, key))
		left.register(t)
		right.register(t)
		if left.spec.KeyRef == right.spec.KeyRef || !bytes.Equal(left.spki, right.spki) {
			t.Fatal("fixture does not exercise distinct references")
		}
		g := activationGuard(t, left, right)
		for _, sites := range [][2]*activationSite{{left, right}, {right, left}} {
			f, peer := sites[0], sites[1]
			a := f.candidate(t, []identity.PublicKey{}, peer)
			c := f.catalog(t, a.OtherRoles)
			if _, err := c.Activate(t.Context(), g, f.store, a); !errors.Is(err, registry.ErrConflict) {
				t.Fatal("shared issuer material admitted", err)
			}
			assertRevision(t, f.store, a.Expected)
		}
	})
	for _, first := range []string{"role", "CA"} {
		t.Run(first+" first", func(t *testing.T) {
			left := activationSetup(t, single(t, ec(t)))
			left.register(t)
			right := activationSetup(t, pair(t, composite.MLDSA44Ed25519, true))
			info, err := composite.ParseSubjectPublicKeyInfo(right.spki, limits())
			must(t, err)
			raw := info.Key().Bytes()
			role, err := x509.MarshalPKIXPublicKey(ed25519.PublicKey(raw[len(raw)-ed25519.PublicKeySize:]))
			must(t, err)
			if first == "CA" {
				right.register(t)
			}
			g := activationGuard(t, left, right)
			a := left.candidate(t, []identity.PublicKey{subjectIdentity(t, role)}, right)
			c := left.catalog(t, a.OtherRoles)
			if first == "CA" {
				if _, err := c.Activate(t.Context(), g, left.store, a); !errors.Is(err, registry.ErrConflict) {
					t.Fatal("issuer component as managed role", err)
				}
				assertRevision(t, left.store, a.Expected)
				return
			}
			active, err := c.Activate(t.Context(), g, left.store, a)
			must(t, err)
			right.register(t)
			b := right.candidate(t, []identity.PublicKey{}, left)
			d := right.catalog(t, b.OtherRoles)
			if _, err := d.Activate(t.Context(), g, right.store, b); !errors.Is(err, registry.ErrConflict) {
				t.Fatal("managed role inside an issuer", err)
			}
			assertRevision(t, left.store, active)
			assertRevision(t, right.store, b.Expected)
		})
	}
}

func TestCatalogActivationProviderLoss(t *testing.T) {
	f := activationSetup(t, pair(t, composite.MLDSA44Ed25519, true))
	f.register(t)
	g := activationGuard(t, f)
	a := f.candidate(t, []identity.PublicKey{})
	c := f.catalog(t, a.OtherRoles)
	ctx := t.Context()
	must(t, c.ValidateActivation(ctx, g, f.store, a))
	// Close the actual pair while its public metadata remain available.
	// The earlier proof cannot be reused to commit with an unusable key.
	pair := c.entries[f.spec.Path.Generation].signer.key.(pairKey)
	must(t, pair.signer.Close())
	if _, err := c.Activate(ctx, g, f.store, a); !errors.Is(err, ErrProof) {
		t.Fatal("activated without renewed possession", err)
	}
	assertRevision(t, f.store, a.Expected)
}

func TestCatalogActivationOwnership(t *testing.T) {
	f := activationSetup(t, single(t, ec(t)))
	f.register(t)
	g := activationGuard(t, f)
	a := f.candidate(t, []identity.PublicKey{})
	c := f.catalog(t, a.OtherRoles)
	alias := *c
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Second)
	defer cancel()
	done := make(chan error, 1)
	var active registry.Revision
	err := c.withSigners(ctx, g, f.store, a, func(bound registry.Activation) error {
		go func() { done <- alias.Close() }()
		// A queued writer prevents new readers. Wait for that event rather
		// than assuming a scheduler delay, then use the actual guard.
		for c.membership.TryRLock() {
			c.membership.RUnlock()
			if err := ctx.Err(); err != nil {
				return err
			}
			runtime.Gosched()
		}
		select {
		case <-done:
			return errors.New("released handle while candidate in use")
		default:
		}
		var err error
		active, err = g.Activate(ctx, f.store, bound)
		return err
	})
	must(t, err)
	must(t, <-done)
	assertRevision(t, f.store, active)
	a.Expected = active
	if err := c.CheckCurrent(ctx, g, f.store, a); !errors.Is(err, ErrClosed) {
		t.Fatal("closed catalog still usable", err)
	}
}

func TestCatalogActivationCrossRole(t *testing.T) {
	left := activationSetup(t, single(t, ec(t)))
	right := activationSetup(t, single(t, ec(t)))
	left.register(t)
	right.register(t)
	g := activationGuard(t, left, right)
	roles := []identity.PublicKey{subjectIdentity(t, single(t, ec(t)).spki)}
	ctx := t.Context()
	a := left.candidate(t, roles, right)
	c := left.catalog(t, roles)
	active, err := c.Activate(ctx, g, left.store, a)
	must(t, err)
	b := right.candidate(t, roles, left)
	other := right.catalog(t, roles)
	if _, err := other.Activate(ctx, g, right.store, b); !errors.Is(err, registry.ErrConflict) {
		t.Fatal("managed key shared by two domains", err)
	}
	assertRevision(t, right.store, b.Expected)
	a.Expected = active
	a.OtherRoles = []identity.PublicKey{}
	missing := left.catalog(t, a.OtherRoles)
	if err := missing.CheckCurrent(ctx, g, left.store, a); !errors.Is(err, registry.ErrConflict) {
		t.Fatal("changed role inventory on reopening", err)
	}
	assertRevision(t, left.store, active)
}

func TestCatalogActivationPrepublication(t *testing.T) {
	f := activationSetup(t, single(t, ec(t)))
	f.register(t)
	ref, err := f.store.RegisterCRLScope(registry.CRLScope{Owner: f.spec.Path, IDP: testPoint})
	must(t, err)
	f.spec.CRLScope = ref
	f.spec.State = decision.Prepared
	g := activationGuard(t, f)
	ctx := t.Context()
	roles := []identity.PublicKey{}
	c := f.catalog(t, roles)
	prepared := f.candidate(t, roles)
	base, err := c.Activate(ctx, g, f.store, prepared)
	must(t, err)

	f.spec.State = decision.Active
	next := f.candidate(t, roles)
	publisher := f.catalog(t, roles)
	if err := publisher.ValidateActivation(ctx, g, f.store, next); err == nil {
		t.Fatal("admitted without publication")
	}
	assertRevision(t, f.store, base)
	grant := listAuthorization(t, f.store, f.spec.Path, ref, f.spec.KeyRef, f.spec.Profile)
	at := time.Now().UTC().Truncate(time.Second)
	end := at.Add(time.Hour)
	if _, _, err := publisher.SignCRL(ctx, g, f.store, grant, at, end); err == nil {
		t.Fatal("prepared generation received an ordinary signing right")
	}
	grant.Candidate = next.Candidate
	if _, _, err := publisher.SignCRL(ctx, g, f.store, grant, at, end); !errors.Is(err, registry.ErrConflict) {
		t.Fatal("prepublication without explicit permission", err)
	}
	grant.Policy.Issuer.PublishCRL = decision.Allow
	reservation, digest, err := publisher.SignCRL(ctx, g, f.store, grant, at, end)
	must(t, err)
	if reservation.Number != "1" {
		t.Fatal("a refusal consumed a number")
	}
	grant.Reservation = reservation
	der, err := g.ReadbackCRL(f.store, grant, testPoint)
	must(t, err)
	if sha256.Sum256(der) != digest {
		t.Fatal("different prepublication bytes")
	}
	if err := publisher.ValidateActivation(ctx, g, f.store, next); err == nil {
		t.Fatal("admitted before readback confirmation")
	}
	must(t, g.ConfirmCRL(ctx, f.store, grant, map[string][]byte{testPoint: der}))
	assertRevision(t, f.store, base)
	must(t, publisher.ValidateActivation(ctx, g, f.store, next))
	active, err := publisher.Activate(ctx, g, f.store, next)
	must(t, err)
	next.Expected = active
	must(t, publisher.CheckCurrent(ctx, g, f.store, next))

	// Interrupt a later publication between staging and confirmation.
	// Only the dedicated publisher may reopen an incomplete revision.
	later := listAuthorization(t, f.store, f.spec.Path, ref, f.spec.KeyRef, f.spec.Profile)
	reservation, _, err = publisher.SignCRL(ctx, g, f.store, later, at, end)
	must(t, err)
	later.Reservation = reservation
	if err := publisher.CheckCurrent(ctx, g, f.store, next); err == nil {
		t.Fatal("ordinary service opened with unconfirmed list")
	}
	must(t, publisher.CheckPublisher(ctx, g, f.store, next))
	der, err = g.ReadbackCRL(f.store, later, testPoint)
	must(t, err)
	must(t, g.ConfirmCRL(ctx, f.store, later, map[string][]byte{testPoint: der}))
	must(t, publisher.CheckCurrent(ctx, g, f.store, next))
	assertRevision(t, f.store, active)
}

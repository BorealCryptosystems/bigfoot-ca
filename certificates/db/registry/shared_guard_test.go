// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
	"github.com/smallstep/nosql/testutil"
)

func sharedFixture(t *testing.T, target testutil.SQLBackend) (fixture, *Store) {
	t.Helper()
	admin, err := nosql.New(target.Name, target.DSN)
	must(t, err)
	t.Cleanup(func() { must(t, admin.Close()) })
	f := fixture{key: newKey(t)}
	f.c.Site = Site{Authority: uuid.New(), Attempt: uuid.New(), Domain: uuid.New(), Engine: Engine(target.Name), Role: role, Schema: schema, KeyPlan: digest("shared issuer"), Configuration: digest("shared operator")}
	f.csr, err = x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "issuer"}}, f.key)
	must(t, err)
	db := admin.(database.TransactionalDB)
	must(t, PrepareDatabaseSchema(db, f.c.Site))
	t.Cleanup(func() { must(t, admin.DeleteTable(databaseTable(f.c.Site))) })
	f.c, err = InitializeDatabase(t.Context(), db, f.c.Site, f.csr, f.prove)
	must(t, err)
	return f, sharedPeer(t, target, f.c)
}

func sharedPeer(t *testing.T, target testutil.SQLBackend, c Config) *Store {
	t.Helper()
	opened, err := nosql.New(target.Name, target.DSN, nosql.WithSQLSchemaValidationOnly())
	must(t, err)
	s, err := OpenDatabase(opened.(database.TransactionalDB), c)
	if err != nil {
		_ = opened.Close()
		t.Fatal(err)
	}
	s.now = clock
	t.Cleanup(func() { must(t, s.Close()) })
	return s
}

func TestSharedGuardActivationSQL(t *testing.T) {
	for _, target := range testutil.SQLBackends(t) {
		t.Run(target.Name, func(t *testing.T) {
			f, a := sharedFixture(t, target)
			e := guardIssuer(t, a, f)
			b := sharedPeer(t, target, f.c)
			idA, idB := uuid.New(), uuid.New()
			if _, err := newGuard([]*Store{a}, time.Second, 8, map[*Store]*Replica{}); err != ErrInvalid || a.effects.Load() != nil {
				t.Fatal("incomplete incarnation map published", err)
			}
			ga, err := NewSharedGuard([]*Store{a}, time.Second, 8, idA)
			must(t, err)
			gb, err := NewSharedGuard([]*Store{b}, time.Second, 8, idB)
			must(t, err)
			q := revisionInput(f, e.path)
			// A shared activation cannot omit its approved readiness requirement.
			missing := activationInput(t, a, q, e)
			if _, err := ga.Activate(t.Context(), a, missing); err != ErrInvalid {
				t.Fatal("missing replica requirement accepted", err)
			}
			q.Replicas = &ReplicaRequirement{Members: []uuid.UUID{idA, idB}, MaxAgeSeconds: 60}
			input := activationInput(t, a, q, e)
			must(t, ga.ConfirmReplica(t.Context(), a, input, ga.replicas[a]))
			if _, err := ga.Activate(t.Context(), a, input); err == nil {
				t.Fatal("missing replica confirmed implicitly")
			}
			must(t, gb.ConfirmReplica(t.Context(), b, input, gb.replicas[b]))
			head, err := ga.Activate(t.Context(), a, input)
			must(t, err)
			observed, err := b.CurrentRevision()
			must(t, err)
			if observed != head {
				t.Fatal("shared head diverged")
			}
			if repeated, err := gb.Activate(t.Context(), b, input); err != nil || repeated != head {
				t.Fatal("same activation receipt not observed", err)
			}
			input.Expected = head
			must(t, gb.CheckCurrent(t.Context(), b, input))
			testSharedPopulationActivation(t, a, b, ga, gb)
			// Invalid setup must not replace the running incarnation.
			invalid := sharedPeer(t, target, f.c)
			if _, err := NewSharedGuard([]*Store{invalid, invalid}, time.Second, 8, idA); err != ErrConflict {
				t.Fatal("duplicate participant accepted", err)
			}
			if still, err := a.CurrentRevision(); err != nil || still != head {
				t.Fatal("invalid setup fenced the active replica", err)
			}
			// A new incarnation fences the former process without closing B.
			replacement := sharedPeer(t, target, f.c)
			_, err = NewSharedGuard([]*Store{replacement}, time.Second, 8, idA)
			must(t, err)
			if _, err := a.CurrentRevision(); err != ErrConflict {
				t.Fatal("old incarnation remained usable", err)
			}
			must(t, gb.CheckCurrent(t.Context(), b, input))
		})
	}
}

func TestSharedGuardIndependentEffectsSQL(t *testing.T) {
	for _, target := range testutil.SQLBackends(t) {
		t.Run(target.Name, func(t *testing.T) {
			f, a := sharedFixture(t, target)
			e := guardIssuer(t, a, f)
			b := sharedPeer(t, target, f.c)
			ga, err := NewSharedGuard([]*Store{a}, time.Second, 8, uuid.New())
			must(t, err)
			gb, err := NewSharedGuard([]*Store{b}, time.Second, 8, uuid.New())
			must(t, err)
			ra, tbsA := plan(t, e, 6001, "shared-A")
			rb, tbsB := plan(t, e, 6002, "shared-B")
			idA, err := a.Reserve(ra)
			must(t, err)
			idB, err := b.Reserve(rb)
			must(t, err)
			fa := describeGuard(t, ga, a, idA, guardBinding(a))
			fb := describeGuard(t, gb, b, idB, guardBinding(b))
			started := make(chan struct{})
			release := make(chan struct{})
			done := make(chan error, 1)
			go func() {
				_, err := ga.Commit(t.Context(), fa, func() ([]byte, error) {
					close(started)
					<-release
					return guardSign(e, tbsA)
				})
				done <- err
			}()
			select {
			case <-started:
			case err := <-done:
				t.Fatal("A failed before reaching its signer", err)
			}
			// No process-local or SQL-wide writer is retained around A's provider.
			_, err = gb.Commit(t.Context(), fb, func() ([]byte, error) { return guardSign(e, tbsB) })
			close(release)
			must(t, err)
			must(t, <-done)
			_, err = gb.Deliver(t.Context(), b, idA, ra.Principal)
			must(t, err)
			_, err = ga.Deliver(t.Context(), a, idB, rb.Principal)
			must(t, err)
			must(t, blockTestSubject(b, ra.SPKI, incidentDecision(b, incidentKey(t, ra.SPKI))))
			if _, err := ga.Deliver(t.Context(), a, idA, ra.Principal); err == nil {
				t.Fatal("peer compromise not enforced")
			}
			if _, err := ga.Commit(t.Context(), fa, func() ([]byte, error) { t.Fatal("committed signature repeated"); return nil, ErrConflict }); err == nil {
				t.Fatal("committed effect replayed")
			}
		})
	}
}

// Independent database sessions must serialize different approvals for a
// single catalog version. No process-local guard can decide this conflict.
func testSharedPopulationActivation(t *testing.T, a, b *Store, ga, gb *Guard) {
	t.Helper()
	ctx := t.Context()
	refs := make([]Digest, 2)
	for i, store := range []*Store{a, b} {
		base, c, err := store.CertificateGroups()
		must(t, err)
		c.Groups = append(c.Groups, CertificateGroup{ID: uuid.New(), Name: []string{"alpha", "beta"}[i], State: GroupActive})
		proposal, err := store.PreparePopulation(ctx, PopulationDraft{Base: base, Catalog: c, Action: "configure", Author: "owner", Reason: "shared activation"})
		must(t, err)
		refs[i] = proposal.Fingerprint()
		must(t, store.ApprovePopulation(ctx, refs[i], "reviewer"))
	}
	start := make(chan struct{})
	type result struct {
		rev PopulationRevision
		err error
	}
	results := make(chan result, 2)
	for i, store := range []*Store{a, b} {
		go func() {
			<-start
			head, err := []*Guard{ga, gb}[i].ActivatePopulation(ctx, store, refs[i], "publisher")
			results <- result{head, err}
		}()
	}
	close(start)
	x, y := <-results, <-results
	if x.err != nil {
		x, y = y, x
	}
	if x.err != nil || y.err != ErrConflict || x.rev.Number != 1 {
		t.Fatalf("expected one decision and one conflict: %v / %v", x.err, y.err)
	}
	for _, store := range []*Store{a, b} {
		base, c, err := store.CertificateGroups()
		must(t, err)
		if base != x.rev || len(c.Groups) != 2 {
			t.Fatal("inconsistent group revision")
		}
	}
	again, err := gb.ActivatePopulation(ctx, b, x.rev.Digest, "publisher")
	must(t, err)
	if again != x.rev {
		t.Fatal("duplicate activation")
	}
}

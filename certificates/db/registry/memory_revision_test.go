//go:build nosqlmemory

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

func openMemoryRevision(t *testing.T) (*Store, fixture, database.TransactionalDB) {
	t.Helper()
	opened, err := nosql.New("memory", "")
	must(t, err)
	db := opened.(database.TransactionalDB)
	f := fixture{key: newKey(t)}
	f.c.Site = Site{Authority: uuid.New(), Attempt: uuid.New(), Domain: uuid.New(), Engine: Memory, Role: role, Schema: schema, KeyPlan: digest("key"), Configuration: digest("configuration")}
	f.csr, err = x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "memory-revision"}}, f.key)
	must(t, err)
	must(t, PrepareDatabaseSchema(db, f.c.Site))
	f.c, err = InitializeDatabase(t.Context(), db, f.c.Site, f.csr, f.prove)
	must(t, err)
	s, err := OpenDatabase(db, f.c)
	must(t, err)
	s.now = clock
	t.Cleanup(func() {
		if err := s.Close(); err != nil && !errors.Is(err, ErrClosed) {
			t.Error(err)
		}
	})
	return s, f, db
}

func TestMemoryEnrollmentDNAuthority(t *testing.T) {
	s, f, _ := openMemoryRevision(t)
	exerciseEnrollmentDNAuthority(t, s, f)
}

func TestMemoryRevisionLifecycle(t *testing.T) {
	s, f, db := openMemoryRevision(t)
	e := guardIssuer(t, s, f)
	scope := crlRegister(t, s, e, crlFirstURL)
	revoke, _ := crlIssue(t, s, e, scope, 110)
	g := guardOpen(t, s)
	q := revisionInput(f, e.path)
	q.Spec.Issuers[0].CRLScope = scope
	for i := 0; i < 2; i++ {
		before, err := s.CurrentRevision()
		must(t, err)
		a := activationInput(t, s, q, e)
		actual, err := s.CurrentRevision()
		must(t, err)
		if actual != before {
			t.Fatal("preparation activated")
		}
		if i == 0 {
			if _, err := g.Activate(t.Context(), s, a); err == nil {
				t.Fatal("activation without publication")
			}
			publishForActivation(t, g, s, e, scope, Digest{})
		}
		must(t, g.ValidateActivation(t.Context(), s, a))
		head, err := g.Activate(t.Context(), s, a)
		must(t, err)
		if _, err := g.Activate(t.Context(), s, a); !errors.Is(err, ErrConflict) {
			t.Fatal("activation replay", err)
		}
		q.Expected, q.Previous = head.Number, head.Candidate
		q.Approval = digest("second explicit approval")
	}
	if _, err := s.Receipt(revoke.Issuance); err != nil {
		t.Fatal("prior receipt lost", err)
	}
	must(t, s.Close())
	if _, err := OpenDatabase(db, f.c); !errors.Is(err, ErrClosed) {
		t.Fatal("ephemeral registry reopened", err)
	}
}

func TestMemoryCertificateGroup(t *testing.T) {
	s, site, _ := openMemoryRevision(t)
	d := pairOnStore(t, s, site)
	head, c := populationFixture(t, d)
	leaf := issueGroupLeaf(t, d, 302, "application")
	m, err := s.Membership(leaf.Fingerprint)
	must(t, err)
	if m.Current != c.Groups[1].ID || m.Revision != head {
		t.Fatal("incorrect membership")
	}
	if _, err := s.Membership(digest("unknown")); !errors.Is(err, ErrMissing) {
		t.Fatal("missing fingerprint accepted")
	}
}

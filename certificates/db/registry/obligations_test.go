// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/google/uuid"
)

func checkRetirement(t *testing.T, s *Store, e issuer, ref Digest, at time.Time, want error) {
	t.Helper()
	err := s.run(false, func(tx transaction) error {
		return s.checkClosure(tx, e.path.Generation, ref, at)
	})
	if err != want {
		t.Fatalf("retirement at %s: got %v, want %v", at, err, want)
	}
}

func TestObligationClosure(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		s := f.open(t)
		e := primary(t, s, f)
		at := clock().Add(time.Minute)
		after := at.Add(time.Second)
		checkRetirement(t, s, e, Digest{}, time.Time{}, ErrInvalid)
		checkRetirement(t, s, e, Digest{}, clock(), nil)
		checkRetirement(t, s, e, digest("unknown"), clock(), ErrConflict)
		ref := crlRegister(t, s, e, crlFirstURL, crlAlias)
		checkRetirement(t, s, e, Digest{}, clock(), ErrConflict)
		checkRetirement(t, s, e, ref, clock(), nil)
		other := crlSecond(t, s)
		foreign := crlRegister(t, s, other, crlNextURL)
		checkRetirement(t, s, e, foreign, after, ErrConflict)

		a, ta := plan(t, e, 45, "first")
		a.Publication = ref
		b, tb := plan(t, e, 46, "second")
		b.Publication = ref
		first, err := s.Reserve(a)
		must(t, err)
		second, err := s.Reserve(b)
		must(t, err)
		if _, err := s.Reserve(b); err != ErrConflict {
			t.Fatal("repeat reservation", err)
		}
		der := sign(t, e, tb)
		must(t, s.Complete(second, der, clock()))
		if err := s.Complete(second, der, clock()); err != ErrConflict {
			t.Fatal("repeat receipt", err)
		}
		if err := s.Complete(first, der, clock()); err == nil {
			t.Fatal("wrong receipt closed the reservation")
		}
		must(t, s.Close())
		s = f.open(t)
		checkRetirement(t, s, e, ref, after, ErrConflict)
		checkRetirement(t, s, other, foreign, clock(), nil)
		must(t, s.Complete(first, sign(t, e, ta), clock()))
		checkRetirement(t, s, e, ref, at, ErrConflict)
		checkRetirement(t, s, e, ref, after, nil)
		receipt, err := s.Receipt(second)
		must(t, err)
		if !bytes.Equal(receipt.Leaf, der) {
			t.Fatal("retirement lost the archived receipt")
		}
	})
}

func TestObligationPublication(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		s := f.open(t)
		e := primary(t, s, f)
		ref := crlRegister(t, s, e, crlFirstURL)
		rev, _ := crlIssue(t, s, e, ref, 24)
		at := clock().Add(2 * time.Minute)
		crlPublish(t, s, e, ref)
		must(t, s.RecordRevocation(rev))
		checkRetirement(t, s, e, ref, at, ErrConflict)
		r, tbs := crlPrepare(t, s, e, ref)
		must(t, s.ReserveCRL(r))
		checkRetirement(t, s, e, ref, at, ErrConflict)
		der := sign(t, e, tbs)
		must(t, s.StoreCRL(r, der, clock()))
		checkRetirement(t, s, e, ref, at, ErrConflict)
		must(t, s.ConfirmCRL(r, map[string][]byte{crlFirstURL: der}, clock()))
		checkRetirement(t, s, e, ref, clock(), ErrConflict)
		must(t, s.Close())
		s = f.open(t)
		checkRetirement(t, s, e, ref, at, nil)
		checkRetirement(t, s, e, ref, clock().Add(time.Hour), nil)
		if got, err := s.PublishedCRL(ref, at); err != nil || !bytes.Equal(der, got) {
			t.Fatal("confirmed publication changed", err)
		}
		next, _ := crlPrepare(t, s, e, ref)
		must(t, s.ReserveCRL(next))
		checkRetirement(t, s, e, ref, at, ErrConflict)
	})
}

func TestObligationIndexIntegrity(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		s := f.open(t)
		e := primary(t, s, f)
		id := e.path.Generation
		ref := crlRegister(t, s, e, crlFirstURL, crlAlias)
		idx := s.config.index
		key := idx("obligations", id[:])
		var before obligations
		must(t, s.run(false, func(tx transaction) error {
			var err error
			before, err = s.obligations(tx, id)
			return err
		}))
		rev, req := crlIssue(t, s, e, ref, 51)
		must(t, s.RecordRevocation(rev))
		der := crlPublish(t, s, e, ref)
		at := clock().Add(2 * time.Minute)
		checkRetirement(t, s, e, ref, at, nil)
		urlHash := sha256.Sum256([]byte(crlAlias))
		listHash := sha256.Sum256(der)
		proof := crlRead(t, s, ref).Published
		checks := []struct {
			name  string
			key   []byte
			value any
		}{
			{"stale pointer", key, before},
			{"lost head", key, nil},
			{"lost change", idx("obligation-change", id[:], number(before.Change+2)), Digest{}},
			{"scope owner", idx("crl-owner", id[:]), digest("other")},
			{"alias", idx("crl-url", urlHash[:]), digest("wrong scope")},
			{"serial", idx("qualified", id[:], []byte(req.Serial)), uuid.New()},
			{"receipt", idx("receipt", rev.Issuance[:]), Result{}},
			{"publication count", idx("head", []byte("publication"), ref[:]), head{Count: 2}},
			{"publication link", idx("entry", []byte("publication"), ref[:], number(1)), uuid.New()},
			{"decision", idx("crl-sequence", ref[:], number(1)), crlDecisionLink{}},
			{"confirmation", idx("crl-proof", ref[:], []byte(proof.Number)), CRLProof{}},
			{"CRL bytes", idx("list-part", listHash[:], number(0)), nil},
		}
		for _, tc := range checks {
			t.Run(tc.name, func(t *testing.T) {
				// Force rollback on every path, including unexpected acceptance.
				var observed error
				err := s.run(true, func(tx transaction) error {
					if err := write(tx, tc.key, tc.value); err != nil {
						return err
					}
					observed = s.checkClosure(tx, id, ref, at)
					return ErrUncertain
				})
				if err != ErrUncertain || observed != ErrStore {
					t.Fatalf("inconsistent index: closure %v, transaction %v", observed, err)
				}
				checkRetirement(t, s, e, ref, at, nil)
			})
		}
	})
}

func TestObligationEarlierLeafExpiresLast(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		s := f.open(t)
		e := primary(t, s, f)
		longer, _ := plan(t, e, 70, "longer")
		expiry := clock().Add(6 * time.Minute)
		template := &x509.Certificate{
			Subject:        pkix.Name{CommonName: "longer.test"},
			KeyUsage:       x509.KeyUsageDigitalSignature,
			AuthorityKeyId: e.cert.SubjectKeyId,
			NotBefore:      clock().Add(-time.Minute),
			NotAfter:       expiry,
		}
		alg, err := asn1.Marshal(algorithm())
		must(t, err)
		tbs, err := composite.MarshalUnsignedX509Template(template, e.cert.RawSubject, longer.SPKI, alg, 70, derLimits())
		must(t, err)
		longer.TBSHash = sha256.Sum256(tbs)
		id, err := s.Reserve(longer)
		must(t, err)
		must(t, s.Complete(id, sign(t, e, tbs), clock()))
		checkRetirement(t, s, e, Digest{}, expiry, ErrConflict)
		checkRetirement(t, s, e, Digest{}, expiry.Add(time.Second), nil)

		ref := crlRegister(t, s, e, crlFirstURL)
		checkRetirement(t, s, e, ref, expiry, ErrConflict)
		checkRetirement(t, s, e, ref, expiry.Add(time.Second), nil)
		crlIssue(t, s, e, ref, 71)
		checkRetirement(t, s, e, ref, expiry, ErrConflict)
		checkRetirement(t, s, e, ref, expiry.Add(time.Second), nil)
	})
}

func TestObligationOpaqueReference(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		s := f.open(t)
		e := primary(t, s, f)
		candidate := CRLScope{Owner: e.path, IDP: crlFirstURL}
		ref, err := candidate.reference(s.config)
		must(t, err)
		crlIssue(t, s, e, ref, 72)
		if _, err := s.RegisterCRLScope(candidate); err != ErrConflict {
			t.Fatal("local list reinterpreted earlier opaque publication", err)
		}
		checkRetirement(t, s, e, Digest{}, clock().Add(2*time.Minute), nil)
		next := crlRegister(t, s, e, crlNextURL)
		checkRetirement(t, s, e, next, clock().Add(2*time.Minute), nil)
	})
}

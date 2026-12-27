// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math"
	"math/big"
	"testing"
	"time"

	"github.com/google/uuid"
)

func parentCRL(t *testing.T, issuer issuer, number int64, at time.Time, revoked ...issuer) []byte {
	t.Helper()
	list := &x509.RevocationList{
		Number:     big.NewInt(number),
		ThisUpdate: at, NextUpdate: at.Add(5 * time.Minute),
	}
	for _, target := range revoked {
		list.RevokedCertificateEntries = append(list.RevokedCertificateEntries, x509.RevocationListEntry{
			SerialNumber: target.cert.SerialNumber, RevocationTime: at, ReasonCode: 2,
		})
	}
	raw, err := x509.CreateRevocationList(rand.Reader, list, issuer.cert, issuer.key)
	must(t, err)
	return raw
}

func TestParentEvidence(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		s := f.open(t)
		root := ca(t, "Root", newKey(t), nil, 1)
		parent := ca(t, "Parent", newKey(t), &root, 2)
		sub := ca(t, "Subordinate", f.key, &parent, 3)
		pin := sha256.Sum256(root.cert.Raw)
		must(t, s.PinAnchor(root.cert.Raw, pin, clock()))
		path, err := s.RegisterPath(uuid.New(), f.c.Site.KeyPlan, pin, [][]byte{parent.cert.Raw, sub.cert.Raw}, clock())
		must(t, err)
		if ok, err := s.CheckParent(path, clock()); err == nil || ok {
			t.Fatal("parent status inferred")
		}
		proof := parentCRL(t, parent, 1, clock())
		if err := s.RecordParent(path, proof, clock(), math.MaxUint64); err != ErrInvalid {
			t.Fatal("age overflow", err)
		}
		for _, bad := range [][]byte{nil, parentCRL(t, root, 1, clock()), parentCRL(t, parent, 2, clock().Add(time.Second)), parentCRL(t, parent, 2, clock().Add(-5*time.Minute)), bytes.Clone(proof)} {
			if bytes.Equal(bad, proof) {
				bad[len(bad)-1] ^= 1
			}
			if err := s.RecordParent(path, bad, clock(), 60); err == nil {
				t.Fatal("unverified parent evidence")
			}
		}
		must(t, s.RecordParent(path, proof, clock(), 60))
		must(t, s.Close())
		s = f.open(t)
		if allowed, err := s.CheckParent(path, clock().Add(time.Minute-time.Nanosecond)); err != nil || !allowed {
			t.Fatal("fresh status rejected", err)
		}
		at := clock().Add(time.Minute)
		if allowed, err := s.CheckParent(path, at); err != nil || allowed {
			t.Fatal("not suspended", err)
		}
		if err := s.RecordParent(path, parentCRL(t, parent, 2, at), at, 0); err != ErrConflict {
			t.Fatal("relaxed freshness", err)
		}
		if err := s.RecordParent(path, parentCRL(t, parent, 1, at), at, 60); err != ErrConflict {
			t.Fatal("replaced CRL number", err)
		}
		next := parentCRL(t, parent, 2, at)
		must(t, s.RecordParent(path, next, at, 60))
		p, stored, err := s.ParentStatus(path)
		must(t, err)
		if !bytes.Equal(next, stored) || !p.Fresh(at) || p.Revoked || p.Number != "2" {
			t.Fatal("wrong observation")
		}
		if allowed, err := s.CheckParent(path, at); err != nil || !allowed {
			t.Fatal("did not reopen", err)
		}
		must(t, s.RecordParent(path, parentCRL(t, parent, 3, at, sub), at, 60))
		if err := s.RecordParent(path, parentCRL(t, parent, 4, at), at, 60); err != ErrConflict {
			t.Fatal("forgot revocation", err)
		}
		must(t, s.Close())
		s = f.open(t)
		if allowed, err := s.CheckParent(path, at); err == nil || allowed {
			t.Fatal("revoked subordinate usable")
		}
	})
}

func TestRecordedParent(t *testing.T) {
	f := initFixture(t, Bolt)
	s := f.open(t)
	root := ca(t, "Root", newKey(t), nil, 1)
	sub := ca(t, "Subordinate", f.key, &root, 2)
	pin := sha256.Sum256(root.cert.Raw)
	must(t, s.PinAnchor(root.cert.Raw, pin, clock()))
	path, err := s.RegisterPath(uuid.New(), f.c.Site.KeyPlan, pin, [][]byte{sub.cert.Raw}, clock())
	must(t, err)
	must(t, s.RecordParent(path, parentCRL(t, root, 1, clock()), clock(), 0))
	at := clock().Add(5 * time.Minute)
	p, _, err := s.ParentStatus(path)
	must(t, err)
	if p.Fresh(at) {
		t.Fatal("expired evidence labelled fresh")
	}
	if allowed, err := s.CheckParent(path, at); err != nil || !allowed {
		t.Fatal("recorded mode suspended", err)
	}
}

func TestEnrollOnce(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		s := f.open(t)
		subject := pkix.Name{CommonName: "Subordinate"}
		dn, err := asn1.Marshal(subject.ToRDNSequence())
		must(t, err)
		spki, err := x509.MarshalPKIXPublicKey(&f.key.PublicKey)
		must(t, err)
		e := Enrollment{ID: uuid.New(), Generation: uuid.New(), KeyRef: f.c.Site.KeyPlan, SubjectDER: dn, SPKI: spki}
		calls := 0
		create := func() ([]byte, error) {
			calls++
			return x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{RawSubject: dn}, f.key)
		}
		first, err := s.EnrollCSR(e, create)
		must(t, err)
		observed, exact, err := s.EnrollmentCSR(e.ID)
		must(t, err)
		if !observed.matches(e) || !bytes.Equal(first, exact) || calls != 1 {
			t.Fatal("incorrect enrollment observation")
		}
		observed.SubjectDER[0] ^= 1
		observed.SPKI[0] ^= 1
		exact[0] ^= 1
		observed, exact, err = s.EnrollmentCSR(e.ID)
		must(t, err)
		if !observed.matches(e) || !bytes.Equal(first, exact) {
			t.Fatal("returned buffers changed durable evidence")
		}
		if _, _, err := s.EnrollmentCSR(uuid.New()); err != ErrMissing {
			t.Fatal("absent enrollment is not missing", err)
		}
		if _, _, err := s.EnrollmentCSR(uuid.Nil); err != ErrInvalid {
			t.Fatal("accepted zero enrollment ID", err)
		}
		must(t, s.Close())
		s = f.open(t)
		restored, err := s.EnrollCSR(e, create)
		must(t, err)
		if calls != 1 || !bytes.Equal(first, restored) {
			t.Fatal("CSR regenerated")
		}
		wrong := e
		wrong.KeyRef = digest("unrelated")
		if _, err := s.EnrollCSR(wrong, create); err != ErrConflict || calls != 1 {
			t.Fatal("changed enrollment", err)
		}
		root := ca(t, "Root", newKey(t), nil, 1)
		sub := ca(t, "Subordinate", f.key, &root, 2)
		pin := sha256.Sum256(root.cert.Raw)
		must(t, s.PinAnchor(root.cert.Raw, pin, clock()))
		register := func(target issuer) error {
			_, err := s.RegisterPath(e.Generation, e.KeyRef, pin, [][]byte{target.cert.Raw}, clock())
			return err
		}
		if register(ca(t, "Subordinate", newKey(t), &root, 3)) == nil {
			t.Fatal("unrelated response")
		}
		must(t, register(sub))
		if register(ca(t, "Subordinate", f.key, &root, 4)) != ErrConflict {
			t.Fatal("response replaced")
		}
		e.ID = uuid.New()
		if _, err := s.EnrollCSR(e, func() ([]byte, error) { return f.csr, nil }); err != ErrUncertain {
			t.Fatal("CSR mismatch", err)
		}
		if _, err := s.EnrollCSR(e, create); err != ErrUncertain || calls != 1 {
			t.Fatal("repeated uncertain signature")
		}
		observed, exact, err = s.EnrollmentCSR(e.ID)
		if err != ErrUncertain || !observed.matches(e) || exact != nil || calls != 1 {
			t.Fatal("uncertain enrollment incorrectly observed", err)
		}
	})
}

func TestListStorage(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		s := f.open(t)
		data := bytes.Repeat([]byte{91}, maxDER*2+19)
		hash := sha256.Sum256(data)
		must(t, s.run(true, func(tx transaction) error { return s.saveList(tx, data) }))
		must(t, s.Close())
		s = f.open(t)
		must(t, s.run(false, func(tx transaction) error {
			got, err := s.loadList(tx, hash)
			if err != nil || !bytes.Equal(got, data) {
				return ErrStore
			}
			return nil
		}))
		must(t, s.run(true, func(tx transaction) error {
			return tx.set(s.config.index("list-part", hash[:], number(maxDER)), make([]byte, maxDER))
		}))
		must(t, s.run(false, func(tx transaction) error {
			if _, err := s.loadList(tx, hash); err != ErrStore {
				t.Fatal("changed fragment accepted")
			}
			return nil
		}))
	})
}

func TestInitialCSR(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		s := f.open(t)
		csr, err := x509.ParseCertificateRequest(f.csr)
		must(t, err)
		e := Enrollment{
			ID: f.c.Site.Attempt, Generation: uuid.New(), KeyRef: f.c.Site.KeyPlan,
			SubjectDER: csr.RawSubject, SPKI: csr.RawSubjectPublicKeyInfo,
		}
		got, err := s.EnrollCSR(e, nil)
		must(t, err)
		if !bytes.Equal(got, f.csr) {
			t.Fatal("initial request changed")
		}
		must(t, s.Close())
		s = f.open(t)
		got, err = s.InitialCSR()
		must(t, err)
		if !bytes.Equal(got, f.csr) {
			t.Fatal("lost initial CSR")
		}
		e.SubjectDER, err = asn1.Marshal(pkix.Name{CommonName: "other"}.ToRDNSequence())
		must(t, err)
		if _, err = s.EnrollCSR(e, nil); err != ErrConflict {
			t.Fatal("wrong initial subject", err)
		}
	})
}

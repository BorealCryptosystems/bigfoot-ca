// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

func TestRevisionCompositeSigner(t *testing.T) {
	pair, err := composite.Generate(composite.MLDSA44Ed25519)
	must(t, err)
	defer pair.Destroy()
	pub, err := pair.PublicKey()
	must(t, err)
	parent := ca(t, "Parent", newKey(t), nil, 1)
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(3),
		Subject:               pkix.Name{CommonName: "Composite CA"},
		BasicConstraintsValid: true,
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		MaxPathLenZero:        true,
		NotBefore:             clock().Add(-time.Hour),
		NotAfter:              clock().Add(time.Hour),
	}
	der, err := composite.CreateCompositeSubjectCertificate(template, parent.cert.Raw, pub, parent.key, derLimits())
	must(t, err)
	name, err := composite.MLDSA44Ed25519.Name()
	must(t, err)
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		s := f.open(t)
		primary := revisionRoot(t, s, f)
		p := revisionInput(f, primary.path)
		pin := sha256.Sum256(parent.cert.Raw)
		must(t, s.PinAnchor(parent.cert.Raw, pin, clock()))
		key := digest("composite CA")
		path, err := s.RegisterPath(uuid.New(), key, pin, [][]byte{der}, clock())
		must(t, err)
		must(t, s.RecordParent(path, parentCRL(t, parent, 1, clock()), clock(), 0))
		p.Spec.Issuers = append(p.Spec.Issuers, IssuerSpec{
			Path: path, KeyRef: key,
			Profile: decision.Algorithm{Name: name}, State: decision.Active,
		})
		_, err = s.PrepareRevision(p, clock())
		must(t, err)
		p.Spec.Issuers[1].Profile = decision.Algorithm{Name: "Ed25519"}
		if _, err = s.PrepareRevision(p, clock()); err != ErrConflict {
			t.Fatal("single profile accepted in place of composite signer", err)
		}
		verifyInitial(t, s)
	})
}

func TestRevisionStoreClock(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		s := f.open(t)
		req, proof := continuityFixture(t, s, f, false)
		path, _, err := s.ContinuityTarget(req)
		must(t, err)
		if _, err = s.PrepareContinuity(req, proof, clock().Add(time.Hour)); err != ErrConflict {
			t.Fatal("accepted future preparation start", err)
		}
		s.now = func() time.Time { return clock().Add(24 * time.Hour) }
		if _, err = s.PrepareContinuity(req, proof, clock()); err == nil {
			t.Fatal("backdated evidence accepted")
		}
		if _, err = s.LoadPath(path); err != ErrMissing {
			t.Fatal("failure staged a path", err)
		}
		verifyInitial(t, s)
	})
}

func TestRevisionClockDuringCommit(t *testing.T) {
	f := initFixture(t, Bolt)
	s := f.open(t)
	root := revisionRoot(t, s, f)
	p := revisionInput(f, root.path)
	for _, offset := range []time.Duration{-time.Second, time.Hour + time.Second} {
		calls := 0
		s.now = func() time.Time {
			calls++
			if calls == 1 {
				return clock()
			}
			return clock().Add(offset)
		}
		if _, err := s.PrepareRevision(p, clock()); err != ErrConflict || calls != 2 {
			t.Fatal("clock not rechecked", err, calls)
		}
		ref, err := p.Digest()
		must(t, err)
		if _, err = s.LoadProposal(ref); err != ErrMissing {
			t.Fatal("unexpected proposal", err)
		}
	}
}

// Set the first reading inside the validity window, and change only the
// transaction's reading. No wall-clock sleeps or external time services.
func transactionClock(t *testing.T, s *Store, second time.Time, check func() error, want error) {
	t.Helper()
	reads := 0
	s.now = func() time.Time {
		reads++
		if reads == 1 {
			return clock()
		}
		return second
	}
	defer func() { s.now = clock }()
	if err := check(); err != want || reads != 2 {
		t.Fatalf("transaction time check: got %v after %d readings, want %v after two", err, reads, want)
	}
}

func TestRevisionParentDeadline(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		s := f.open(t)
		parent := ca(t, "Offline", newKey(t), nil, 1)
		sub := ca(t, "Sub", f.key, &parent, 2)
		pin := sha256.Sum256(parent.cert.Raw)
		must(t, s.PinAnchor(parent.cert.Raw, pin, clock()))
		path, err := s.RegisterPath(uuid.New(), f.c.Site.KeyPlan, pin, [][]byte{sub.cert.Raw}, clock())
		must(t, err)
		must(t, s.RecordParent(path, parentCRL(t, parent, 1, clock()), clock(), 10))
		p := revisionInput(f, path)
		p.Spec.Issuers[0].MaxAgeSeconds = 10
		ref, err := p.Digest()
		must(t, err)
		check := func() error {
			_, err := s.PrepareRevision(p, clock())
			return err
		}
		limit := clock().Add(10 * time.Second)
		transactionClock(t, s, limit, check, ErrConflict)
		if _, err = s.LoadProposal(ref); err != ErrMissing {
			t.Fatal("wrote stale proposal", err)
		}
		transactionClock(t, s, limit.Add(-time.Nanosecond), check, nil)
		verifyInitial(t, s)
	})
}

func TestRevisionContinuityDeadline(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		s := f.open(t)
		req, proof := continuityFixture(t, s, f, false)
		req.MaxAgeSeconds = 10
		path, scope, err := s.ContinuityTarget(req)
		must(t, err)
		prepare := func() error {
			_, err := s.PrepareContinuity(req, proof, clock())
			return err
		}
		limit := clock().Add(10 * time.Second)
		backwards := clock().Add(-time.Nanosecond)
		for _, at := range []time.Time{limit, backwards} {
			transactionClock(t, s, at, prepare, ErrConflict)
			if _, err = s.LoadPath(path); err != ErrMissing {
				t.Fatal("staged without current proof", err)
			}
		}
		transactionClock(t, s, limit.Add(-time.Nanosecond), prepare, nil)
		recheck := func() error {
			return s.RecheckContinuity(path, req.Source.Generation, scope, proof.Candidate, clock())
		}
		transactionClock(t, s, backwards, recheck, ErrConflict)
		transactionClock(t, s, limit, recheck, ErrConflict)
		transactionClock(t, s, limit.Add(-time.Nanosecond), recheck, nil)
		verifyInitial(t, s)
	})
}

func TestRevisionInclusiveNotAfter(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		s := f.open(t)
		root := revisionRoot(t, s, f)
		p := revisionInput(f, root.path)
		check := func() error {
			_, err := s.PrepareRevision(p, clock())
			return err
		}
		transactionClock(t, s, root.cert.NotAfter.Add(time.Nanosecond), check, ErrConflict)
		transactionClock(t, s, root.cert.NotAfter, check, nil)
		verifyInitial(t, s)
	})
}

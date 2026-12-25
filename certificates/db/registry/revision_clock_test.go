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

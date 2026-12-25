// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"strconv"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
	"github.com/google/uuid"
)

func crlSecond(t *testing.T, s *Store) issuer {
	t.Helper()
	e := ca(t, "Second issuer", newKey(t), nil, 33)
	pin := sha256.Sum256(e.cert.Raw)
	must(t, s.PinAnchor(e.cert.Raw, pin, clock()))
	p, err := s.RegisterPath(uuid.New(), digest("second issuer"), pin, nil, clock())
	must(t, err)
	e.path = p
	return e
}

func crlRegister(t *testing.T, s *Store, e issuer, point string, aliases ...string) Digest {
	t.Helper()
	ref, err := s.RegisterCRLScope(CRLScope{Owner: e.path, IDP: point, Aliases: aliases})
	must(t, err)
	return ref
}

func crlRead(t *testing.T, s *Store, ref Digest) CRLStatus {
	t.Helper()
	h, err := s.CRLStatus(ref)
	must(t, err)
	return h
}

func crlIssue(t *testing.T, s *Store, e issuer, ref Digest, n uint64) (RevocationRequest, Request) {
	t.Helper()
	r, tbs := plan(t, e, n, "crl"+strconv.FormatUint(n, 10))
	r.Publication = ref
	id, err := s.Reserve(r)
	must(t, err)
	must(t, s.Complete(id, sign(t, e, tbs), clock()))
	return RevocationRequest{
		Issuance: id, Authority: s.config.Site.Authority, Revision: s.config.Revision, Epoch: s.config.Epoch,
		At: clock(), Reason: 3, Actor: digest("principal"), Proof: digest("authorization"),
	}, r
}

func crlASN(t *testing.T, v any) []byte {
	t.Helper()
	b, err := asn1.Marshal(v)
	must(t, err)
	return b
}

// Construct the exact TBSCertList without using a signing key. The caller
// signs only after winning the reservation, via the real ECDSA signer.
func crlPlan(t *testing.T, s *Store, e issuer, h CRLStatus, entries []CRLDecision) (CRLReservation, []byte) {
	t.Helper()
	type fullName struct {
		Names []asn1.RawValue `asn1:"optional,tag:0"`
	}
	type issuingPoint struct {
		Name fullName `asn1:"optional,tag:0"`
	}
	type authorityKey struct {
		Identifier []byte `asn1:"optional,tag:0"`
	}
	idp := crlASN(t, issuingPoint{
		Name: fullName{Names: []asn1.RawValue{{Class: 2, Tag: 6, Bytes: []byte(h.Policy.IDP)}}},
	})
	num, err := h.NextNumber()
	must(t, err)
	n, ok := new(big.Int).SetString(num, 10)
	if !ok {
		t.Fatal("invalid test number")
	}
	list := pkix.TBSCertificateList{
		Version: 1, Signature: algorithm(), Issuer: e.cert.Subject.ToRDNSequence(),
		ThisUpdate: clock(), NextUpdate: clock().Add(10 * time.Minute),
		Extensions: []pkix.Extension{
			{Id: asn1.ObjectIdentifier{2, 5, 29, 35}, Value: crlASN(t, authorityKey{Identifier: e.cert.SubjectKeyId})},
			{Id: asn1.ObjectIdentifier{2, 5, 29, 20}, Value: crlASN(t, n)},
			{Id: asn1.ObjectIdentifier{2, 5, 29, 28}, Critical: true, Value: idp},
		},
	}
	for _, d := range entries {
		serial, ok := new(big.Int).SetString(d.Serial, 10)
		if !ok {
			t.Fatal("invalid test serial")
		}
		entry := pkix.RevokedCertificate{SerialNumber: serial, RevocationTime: d.Request.At}
		if d.Request.Reason != 0 {
			entry.Extensions = []pkix.Extension{{
				Id: asn1.ObjectIdentifier{2, 5, 29, 21}, Value: crlASN(t, asn1.Enumerated(d.Request.Reason)),
			}}
		}
		list.RevokedCertificates = append(list.RevokedCertificates, entry)
	}
	tbs := crlASN(t, list)
	return CRLReservation{
		Scope: h.Scope, Owner: h.Policy.Owner, Term: h.Term, Epoch: s.config.Epoch, Revision: s.config.Revision,
		Number: num, Producer: uuid.New(), Sequence: h.Sequence, Decisions: h.Decisions, TBSHash: sha256.Sum256(tbs),
	}, tbs
}

func crlPrepare(t *testing.T, s *Store, e issuer, ref Digest) (CRLReservation, []byte) {
	t.Helper()
	h := crlRead(t, s, ref)
	page, err := s.CRLDecisions(ref, h.Sequence, 0, 256)
	must(t, err)
	return crlPlan(t, s, e, h, page)
}

func crlPublish(t *testing.T, s *Store, e issuer, ref Digest) []byte {
	t.Helper()
	r, tbs := crlPrepare(t, s, e, ref)
	must(t, s.ReserveCRL(r))
	der := sign(t, e, tbs)
	must(t, s.StoreCRL(r, der, clock()))
	seen := map[string][]byte{}
	for _, u := range crlRead(t, s, ref).Policy.urls() {
		seen[u] = bytes.Clone(der)
	}
	must(t, s.ConfirmCRL(r, seen, clock()))
	return der
}

const (
	crlFirstURL = "https://ca.example.test/1.0/crl"
	crlAlias    = "https://ca.example.test/crl"
	crlNextURL  = "https://ca.example.test/crl/second"
)

func TestCRLIndependentPopulations(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		s := f.open(t)
		a, b := primary(t, s, f), crlSecond(t, s)
		first := crlRegister(t, s, a, crlFirstURL, crlAlias)
		if _, err := s.RegisterCRLScope(CRLScope{Owner: b.path, IDP: crlNextURL, Aliases: []string{crlAlias}}); err != ErrConflict {
			t.Fatal("took a historical route", err)
		}
		second := crlRegister(t, s, b, crlNextURL)
		if _, err := s.RegisterCRLScope(CRLScope{Owner: a.path, IDP: "https://ca.example.test/unrelated"}); err != ErrConflict {
			t.Fatal("reset a population by changing URL", err)
		}
		foreign, _ := plan(t, a, 41, "wrong scope")
		foreign.Publication = second
		if _, err := s.Reserve(foreign); err != ErrConflict {
			t.Fatal("accepted another issuer's publication", err)
		}
		req, _ := crlIssue(t, s, a, first, 41)
		must(t, s.RecordRevocation(req))
		if err := s.RecordRevocation(req); err != ErrConflict {
			t.Fatal("duplicate decision", err)
		}
		r, tbs := crlPrepare(t, s, a, first)
		must(t, s.ReserveCRL(r))
		if err := s.ReserveCRL(r); err != ErrConflict {
			t.Fatal("duplicate number", err)
		}
		later, _ := crlIssue(t, s, a, first, 42)
		must(t, s.RecordRevocation(later))
		other := crlPublish(t, s, b, second)
		if err := s.StoreCRL(r, other, clock()); err == nil {
			t.Fatal("stored a different population")
		}
		der := sign(t, a, tbs)
		must(t, s.StoreCRL(r, der, clock()))
		if err := s.StoreCRL(r, der, clock()); err != ErrConflict {
			t.Fatal("replaced immutable DER", err)
		}
		must(t, s.Close())
		s = f.open(t)
		candidate, err := s.StagedCRL(r, clock())
		must(t, err)
		if !bytes.Equal(candidate, der) {
			t.Fatal("could not recover staged bytes")
		}
		if _, err = s.PublishedCRL(first, clock()); err != ErrMissing {
			t.Fatal("staged list counted as published")
		}
		observed := map[string][]byte{crlFirstURL: der}
		if err = s.ConfirmCRL(r, observed, clock()); err != ErrConflict {
			t.Fatal("missing alias")
		}
		observed[crlAlias] = other
		if err = s.ConfirmCRL(r, observed, clock()); err != ErrConflict {
			t.Fatal("divergent cache")
		}
		observed[crlAlias] = der
		must(t, s.ConfirmCRL(r, observed, clock()))
		if err = s.ConfirmCRL(r, observed, clock()); err != ErrConflict {
			t.Fatal("replayed confirmation")
		}
		must(t, s.Close())
		s = f.open(t)
		for ref, want := range map[Digest][]byte{first: der, second: other} {
			got, err := s.PublishedCRL(ref, clock())
			must(t, err)
			h := crlRead(t, s, ref)
			if !bytes.Equal(got, want) || h.Published.Number != "1" || h.Reserved != "1" || h.Pending != nil {
				t.Fatal("scope/1 did not survive restart")
			}
			for _, u := range h.Policy.urls() {
				bound, err := s.CRLForURL(u)
				must(t, err)
				if bound != ref {
					t.Fatal("wrong alias")
				}
			}
			if _, err = s.PublishedCRL(ref, clock().Add(10*time.Minute)); err == nil {
				t.Fatal("expired CRL remained current")
			}
		}
		h := crlRead(t, s, first)
		if h.Sequence != 2 || h.Published.Covered != 1 || crlRead(t, s, second).Sequence != 0 {
			t.Fatal("new decision or isolated population lost")
		}
		crlPublish(t, s, a, first)
		if crlRead(t, s, first).Published.Covered != 2 || crlRead(t, s, second).Published.Number != "1" {
			t.Fatal("wrong advancement")
		}
	})
}

func TestCRLCompromiseAndRollback(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		s := f.open(t)
		e := primary(t, s, f)
		ref := crlRegister(t, s, e, crlFirstURL)
		req, r := crlIssue(t, s, e, ref, 55)
		req.Reason = 1
		req.Component = digest("foreign")
		if err := s.RecordRevocation(req); err == nil {
			t.Fatal("unproven component")
		}
		if _, err := s.Revocation(req.Issuance); err != ErrMissing || crlRead(t, s, ref).Sequence != 0 {
			t.Fatal("partial decision")
		}
		key, err := identity.ParseSPKI(r.SPKI)
		must(t, err)
		status, err := s.KeyStatus(key)
		must(t, err)
		if status.Blocked {
			t.Fatal("partial compromise")
		}
		req.Component = Digest{}
		must(t, s.RecordRevocation(req))
		must(t, s.Close())
		s = f.open(t)
		decision, err := s.Revocation(req.Issuance)
		must(t, err)
		status, err = s.KeyStatus(key)
		must(t, err)
		if !status.Blocked || decision.Request != req || decision.Scope != ref || decision.Sequence != 1 {
			t.Fatal("compromise and revocation diverged")
		}
		crlPublish(t, s, e, ref)
	})
}

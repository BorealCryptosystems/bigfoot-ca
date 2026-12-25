// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"reflect"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/google/uuid"
)

func assertCRLProof(t *testing.T, s *Store, h CRLStatus, published []byte) {
	t.Helper()
	if !reflect.DeepEqual(crlRead(t, s, h.Scope), h) {
		t.Fatal("the reservation, snapshot or published proof changed")
	}
	der, err := s.PublishedCRL(h.Scope, clock())
	must(t, err)
	if !bytes.Equal(der, published) || sha256.Sum256(der) != h.Published.Fingerprint {
		t.Fatal("published bytes were replaced")
	}
}

func TestCRLSignedSubstitution(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		s := f.open(t)
		e := primary(t, s, f)
		ref := crlRegister(t, s, e, crlFirstURL)
		published := crlPublish(t, s, e, ref)
		req, _ := crlIssue(t, s, e, ref, 63)
		must(t, s.RecordRevocation(req))
		r, tbs := crlPrepare(t, s, e, ref)
		must(t, s.ReserveCRL(r))
		reserved := crlRead(t, s, ref)
		at := clock().Add(time.Minute)
		var substitute []byte
		for _, tc := range []struct {
			name   string
			number int64
			count  int
			when   time.Time
		}{
			{"different number", 3, 1, clock()},
			{"omitted decision", 2, 0, clock()},
			{"same number and entries with different issue time", 2, 1, clock().Add(time.Second)},
		} {
			// The out-of-band test issuer signs each substitute, so an
			// invalid signature or expired list cannot explain refusal.
			var list pkix.TBSCertificateList
			rest, err := asn1.Unmarshal(tbs, &list)
			must(t, err)
			if len(rest) != 0 || len(list.RevokedCertificates) != 1 {
				t.Fatal("unexpected source list")
			}
			list.Raw = nil
			for i, ext := range list.Extensions {
				if ext.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 20}) {
					list.Extensions[i].Value = crlASN(t, big.NewInt(tc.number))
				}
			}
			if tc.count == 0 {
				list.RevokedCertificates = nil
			}
			list.ThisUpdate = tc.when
			substitute = sign(t, e, crlASN(t, list))
			parsed, err := composite.VerifyIssuerCRL(e.cert.Raw, substitute, crlFirstURL, at)
			must(t, err)
			if sha256.Sum256(parsed.RawTBSRevocationList) == r.TBSHash ||
				parsed.Number.Cmp(big.NewInt(tc.number)) != 0 || len(parsed.RevokedCertificateEntries) != tc.count ||
				!parsed.ThisUpdate.Equal(tc.when) {
				t.Fatalf("wrong signed substitution for %s", tc.name)
			}
			t.Run(tc.name, func(t *testing.T) {
				if err := s.StoreCRL(r, substitute, at); err != ErrConflict {
					t.Fatalf("expected signed reservation conflict, got %v", err)
				}
				if got, err := s.StagedCRL(r, at); err != ErrMissing || got != nil {
					t.Fatal("substitute was staged", err)
				}
				assertCRLProof(t, s, reserved, published)
			})
		}
		good := sign(t, e, tbs)
		must(t, s.StoreCRL(r, good, at))
		staged := crlRead(t, s, ref)
		if err := s.StoreCRL(r, substitute, at); err != ErrConflict {
			t.Fatal("substituted staged bytes", err)
		}
		if err := s.ConfirmCRL(r, map[string][]byte{crlFirstURL: substitute}, at); err != ErrConflict {
			t.Fatal("substituted readback", err)
		}
		assertCRLProof(t, s, staged, published)
		must(t, s.Close())
		s = f.open(t)
		candidate, err := s.StagedCRL(r, at)
		must(t, err)
		if !bytes.Equal(candidate, good) {
			t.Fatal("staged bytes changed after rejection")
		}
		must(t, s.ConfirmCRL(r, map[string][]byte{crlFirstURL: good}, at))
		confirmed := crlRead(t, s, ref)
		if err = s.StoreCRL(r, substitute, at); err != ErrConflict {
			t.Fatal("replaced a confirmed list", err)
		}
		assertCRLProof(t, s, confirmed, good)
	})
}

// Replace one record on the real storage engine and restore its exact bytes
// after the negative check. For a head fault, update its checksum as well:
// the semantic checks must reject damage even past the outer checksum.
func crlSubstituteRow(t *testing.T, s *Store, h CRLStatus, key []byte, damaged any, isHead bool) {
	t.Helper()
	var original, stamp []byte
	mark := s.config.index("crl-change", h.Scope[:], number(h.Change))
	must(t, s.run(true, func(tx transaction) error {
		var err error
		original, err = tx.get(key)
		if err != nil {
			return err
		}
		if err = write(tx, key, damaged); err != nil {
			return err
		}
		if !isHead {
			return nil
		}
		stamp, err = tx.get(mark)
		if err != nil {
			return err
		}
		raw, err := tx.get(key)
		if err != nil {
			return err
		}
		return write(tx, mark, sha256.Sum256(raw))
	}))
	t.Cleanup(func() {
		must(t, s.run(true, func(tx transaction) error {
			if err := tx.set(key, original); err != nil {
				return err
			}
			if isHead {
				return tx.set(mark, stamp)
			}
			return nil
		}))
	})
}

func TestCRLRelatedRecordsAndHead(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		s := f.open(t)
		e := primary(t, s, f)
		ref := crlRegister(t, s, e, crlFirstURL)
		der := crlPublish(t, s, e, ref)
		r, tbs := crlPrepare(t, s, e, ref)
		must(t, s.ReserveCRL(r))
		candidate := sign(t, e, tbs)
		must(t, s.StoreCRL(r, candidate, clock()))
		h := crlRead(t, s, ref)
		idx := s.config.index
		head := idx("crl-head", ref[:])
		check := func(name string, key []byte, damaged any, isHead, breaksHead bool) {
			t.Helper()
			t.Run(name, func(t *testing.T) {
				crlSubstituteRow(t, s, h, key, damaged, isHead)
				if breaksHead {
					if _, err := s.CRLStatus(ref); err != ErrStore {
						t.Fatal("expected inconsistent head", err)
					}
					if err := s.SuspendCRL(ref, h.Term, uuid.New()); err != ErrStore {
						t.Fatal("mutated inconsistent scope", err)
					}
				}
				if got, err := s.PublishedCRL(ref, clock()); err != ErrStore || got != nil {
					t.Fatal("expected inconsistent record without any published bytes", err)
				}
			})
			assertCRLProof(t, s, h, der)
			got, err := s.StagedCRL(r, clock())
			must(t, err)
			if !bytes.Equal(got, candidate) {
				t.Fatal("lost exact pending list")
			}
		}
		proof := h.Published
		proof.Fingerprint = digest("another signed list")
		check("published proof", idx("crl-proof", ref[:], []byte(h.Published.Number)), proof, false, false)
		check("published reservation", idx("crl-reservation", ref[:], []byte(h.Published.Number)), r, false, false)
		pending := r
		pending.Producer = uuid.New()
		check("pending producer", idx("crl-reservation", ref[:], []byte(r.Number)), pending, false, true)
		check("owner binding", idx("crl-owner", e.path.Generation[:]), digest("foreign scope"), false, true)

		for _, tc := range []struct {
			name   string
			mutate func(*CRLStatus)
		}{
			{"scope reference", func(v *CRLStatus) { v.Scope = digest("foreign scope") }},
			{"wrong URL", func(v *CRLStatus) { v.Policy.IDP = crlNextURL }},
			{"invalid producer term", func(v *CRLStatus) { v.Term = 0 }},
			{"noncanonical counter", func(v *CRLStatus) { v.Reserved = "02" }},
			{"missing decision history", func(v *CRLStatus) { v.Sequence = 1 }},
			{"missing recovery", func(v *CRLStatus) { v.Phase = CRLSuspended }},
			{"unknown phase", func(v *CRLStatus) {
				v.Phase = "unknown"
				v.Recovery = uuid.New()
			}},
			{"published number", func(v *CRLStatus) { v.Published.Number = "03" }},
			{"published digest", func(v *CRLStatus) { v.Published.Fingerprint = Digest{} }},
			{"published owner", func(v *CRLStatus) { v.Published.Owner.Generation = uuid.New() }},
			{"published coverage", func(v *CRLStatus) { v.Published.Covered = 1 }},
			{"publication above reservation", func(v *CRLStatus) { v.Published.Number = "3" }},
			{"pending scope", func(v *CRLStatus) { v.Pending.Scope = digest("different") }},
			{"pending owner", func(v *CRLStatus) { v.Pending.Owner.Version = digest("different") }},
			{"pending counter", func(v *CRLStatus) { v.Pending.Number = "3" }},
			{"pending term", func(v *CRLStatus) { v.Pending.Term++ }},
			{"pending coverage", func(v *CRLStatus) { v.Pending.Sequence++ }},
			{"pending number already published", func(v *CRLStatus) { v.Published.Number = v.Reserved }},
			{"pending during suspension", func(v *CRLStatus) {
				v.Phase = CRLSuspended
				v.Recovery = uuid.New()
			}},
			{"staged without reservation", func(v *CRLStatus) { v.Pending = nil }},
		} {
			damaged := h
			copyPending := r
			damaged.Pending = &copyPending
			tc.mutate(&damaged)
			check(tc.name, head, damaged, true, true)
		}
		must(t, s.Close())
		s = f.open(t)
		assertCRLProof(t, s, h, der)
		must(t, s.ConfirmCRL(r, map[string][]byte{crlFirstURL: candidate}, clock()))
		assertCRLProof(t, s, crlRead(t, s, ref), candidate)
	})
}

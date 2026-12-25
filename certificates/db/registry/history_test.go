// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"crypto/sha256"
	"path/filepath"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
	"github.com/google/uuid"
)

func TestHistoricalSerial(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		// The old site's inventory and key manifest are external inputs.
		original := begin(t, engine)
		inventory := digest("sealed inventory")
		dir := filepath.Join(t.TempDir(), "conversion")
		site, err := BeginConversion(dir, engine, original.c.Site.KeyPlan, original.c.Site.Configuration, inventory, original.c.Site.Authority)
		must(t, err)
		original.c.Site = site
		c, err := Resume(dir, site, original.csr, original.prove)
		must(t, err)
		f := fixture{dir: dir, c: c, key: original.key, csr: original.csr}
		if _, err = Open(dir, c); err == nil {
			t.Fatal("conversion served live requests")
		}
		s, err := OpenConversion(dir, c)
		must(t, err)
		defer func() {
			if s.owner != nil {
				must(t, s.Close())
			}
		}()
		a := primary(t, s, f)
		b := ca(t, "Historical root", newKey(t), nil, 222)
		pin := sha256.Sum256(b.cert.Raw)
		must(t, s.PinAnchor(b.cert.Raw, pin, clock()))
		b.path, err = s.RegisterPath(uuid.New(), digest("historical key"), pin, nil, clock())
		must(t, err)
		ra, ta := plan(t, a, 13, "old A")
		rb, tb := plan(t, b, 13, "old B")
		if _, err := s.Reserve(ra); err == nil {
			t.Fatal("new allocation during conversion")
		}
		id1, id2 := uuid.New(), uuid.New()
		der1, der2 := sign(t, a, ta), sign(t, b, tb)
		must(t, s.Import(id1, ra, der1, clock()))
		must(t, s.Import(id2, rb, der2, clock()))
		collision, tbs := plan(t, a, 13, "same name")
		if err := s.Import(uuid.New(), collision, sign(t, a, tbs), clock()); err != ErrConflict {
			t.Fatal("duplicate issuer/serial", err)
		}
		if _, err := s.ByIntent(ACME, collision.Intent, collision.Principal); err != ErrMissing {
			t.Fatal("partial import")
		}
		if err := s.SealConversion(digest("foreign")); err == nil {
			t.Fatal("foreign inventory")
		}
		must(t, s.SealConversion(inventory))
		if err := s.Import(uuid.New(), ra, der1, clock()); err == nil {
			t.Fatal("import after seal")
		}
		must(t, s.Close())
		if _, err := OpenConversion(dir, c); err == nil {
			t.Fatal("reopened sealed conversion")
		}
		live := f.open(t)
		if _, err := live.Resolve("13", uuid.Nil); err != ErrAmbiguous {
			t.Fatal("unqualified lookup", err)
		}
		for _, tc := range []struct {
			generation, id uuid.UUID
			der            []byte
		}{
			{a.path.Generation, id1, der1}, {b.path.Generation, id2, der2},
		} {
			v, err := live.Resolve("13", tc.generation)
			must(t, err)
			result, err := live.Receipt(v.ID)
			must(t, err)
			if v.ID != tc.id || !v.Historical || !bytes.Equal(result.Leaf, tc.der) {
				t.Fatal("wrong qualified receipt")
			}
		}
		next := ca(t, "New signer", newKey(t), nil, 333)
		pin = sha256.Sum256(next.cert.Raw)
		must(t, live.PinAnchor(next.cert.Raw, pin, clock()))
		next.path, err = live.RegisterPath(uuid.New(), digest("next"), pin, nil, clock())
		must(t, err)
		duplicate, _ := plan(t, next, 13, "new")
		if _, err := live.Reserve(duplicate); err != ErrConflict {
			t.Fatal("new serial reused historical serial", err)
		}
	})
}

func TestAtomicRollback(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		s := f.open(t)
		e := primary(t, s, f)
		r, _ := plan(t, e, 77, "rollback")
		key, err := identity.ParseSPKI(r.SPKI)
		must(t, err)
		id := uuid.New()
		// Abort after all writes in the real engine, before its commit.
		err = s.run(true, func(tx transaction) error {
			if err := s.reserve(tx, Reservation{ID: id, Request: r}, key); err != nil {
				return err
			}
			if _, err := s.reservation(tx, id); err != nil {
				return err
			}
			return ErrUncertain
		})
		if err != ErrUncertain {
			t.Fatal("did not reach rollback point", err)
		}
		must(t, s.Close())
		s = f.open(t)
		if _, err := s.ByIntent(ACME, r.Intent, r.Principal); err != ErrMissing {
			t.Fatal("intent survived rollback", err)
		}
		if _, err := s.Resolve(r.Serial, uuid.Nil); err != ErrMissing {
			t.Fatal("serial survived rollback", err)
		}
		ids, _, err := s.Entries(ByKey(key), 0, 4)
		must(t, err)
		if len(ids) != 0 {
			t.Fatal("key survived rollback")
		}
		if _, err := s.Reserve(r); err != nil {
			t.Fatal("reservation indexes remained", err)
		}
	})
}

func TestInvalidInputs(t *testing.T) {
	for _, v := range []string{"", "00", "-1", "+1", "0", "12_3", " 1", "0xff", "730750818665451459101842416358141509827966271488"} {
		if validSerial(v) {
			t.Fatalf("invalid serial %q", v)
		}
	}
	if !validSerial("730750818665451459101842416358141509827966271487") {
		t.Fatal("positive 159-bit serial rejected")
	}
	f := initFixture(t, Bolt)
	s := f.open(t)
	e := primary(t, s, f)
	r, tbs := plan(t, e, 50, "target")
	for _, alter := range []func(*Request){
		func(r *Request) { r.Proof = Digest{} }, func(r *Request) { r.Intent = Digest{} },
		func(r *Request) { r.Order = Digest{} }, func(r *Request) { r.Account = Digest{} },
		func(r *Request) { r.Principal = Digest{} }, func(r *Request) { r.Protocol = "unknown" },
		func(r *Request) { r.Operation = Renew }, func(r *Request) { r.Path.Version = digest("alien") },
		func(r *Request) { r.Serial = "050" }, func(r *Request) { r.SPKI = []byte{1} },
		func(r *Request) { r.Revision++ }, func(r *Request) { r.Path.Generation = uuid.New() },
		func(r *Request) { r.Publication = Digest{} }, func(r *Request) { r.Previous = uuid.New() },
	} {
		bad := r
		alter(&bad)
		if _, err := s.Reserve(bad); err == nil {
			t.Fatal("invalid reservation")
		}
	}
	id, err := s.Reserve(r)
	must(t, err)
	other, otherTBS := plan(t, e, 51, "other")
	if err = s.Complete(id, sign(t, e, otherTBS), clock()); err != ErrConflict {
		t.Fatal("mismatched receipt", err)
	}
	if _, err = s.Receipt(id); err != ErrMissing {
		t.Fatal("recorded mismatched receipt")
	}
	must(t, s.Complete(id, sign(t, e, tbs), clock()))
	other.Previous = id
	other.Operation = Rekey
	other.Account = digest("foreign")
	if _, err = s.Reserve(other); err != ErrConflict {
		t.Fatal("foreign account", err)
	}
	other.Account = r.Account
	other.SPKI = r.SPKI
	if _, err = s.Reserve(other); err != ErrConflict {
		t.Fatal("same-key rekey", err)
	}
	if _, _, err = s.Entries(Index{}, 0, 1); err != ErrInvalid {
		t.Fatal("empty selector")
	}
	if _, _, err = s.Entries(ByProof(r.Proof), 0, 257); err != ErrInvalid {
		t.Fatal("unbounded page")
	}
}

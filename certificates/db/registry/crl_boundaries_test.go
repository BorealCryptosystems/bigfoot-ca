// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"crypto/sha256"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestCRLHistoricalSerial(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		original := begin(t, engine)
		inventory := digest("verified old authority")
		dir := filepath.Join(t.TempDir(), "conversion")
		site, err := BeginConversion(dir, engine, original.c.Site.KeyPlan, original.c.Site.Configuration, inventory, original.c.Site.Authority)
		must(t, err)
		original.c.Site = site
		c, err := Resume(dir, site, original.csr, original.prove)
		must(t, err)
		f := fixture{dir: dir, c: c, key: original.key, csr: original.csr}
		importer, err := OpenConversion(dir, c)
		must(t, err)
		t.Cleanup(func() {
			if err := importer.Close(); err != nil && err != ErrClosed {
				t.Error(err)
			}
		})
		a, b := primary(t, importer, f), crlSecond(t, importer)
		first := crlRegister(t, importer, a, crlFirstURL)
		second := crlRegister(t, importer, b, crlNextURL)
		ra, ta := plan(t, a, 13, "historical first")
		rb, tb := plan(t, b, 13, "historical second")
		ra.Publication = first
		rb.Publication = second
		id := uuid.New()
		must(t, importer.Import(id, ra, sign(t, a, ta), clock()))
		must(t, importer.Import(uuid.New(), rb, sign(t, b, tb), clock()))
		rev := RevocationRequest{
			Authority: c.Site.Authority, Epoch: c.Epoch, Revision: c.Revision,
			Issuance: id, At: clock(), Actor: digest("administrator"), Proof: digest("mandate"),
		}
		if err = importer.RecordRevocation(rev); err != ErrInvalid {
			t.Fatal("live mutation during conversion", err)
		}
		if err := importer.ImportRevocationOnly(a.path, digest("other key")); err != ErrConflict {
			t.Fatal("unrelated restriction accepted", err)
		}
		must(t, importer.ImportRevocationOnly(a.path, sha256.Sum256(a.cert.RawSubjectPublicKeyInfo)))
		if err := importer.ImportEvidence(InventoryArchive, inventory, []byte("[]")); err != ErrInvalid {
			t.Fatal("non-object evidence accepted", err)
		}
		payload := []byte(`{"records":2}`)
		must(t, importer.ImportEvidence(InventoryArchive, inventory, payload))
		if err := importer.ImportEvidence(InventoryArchive, inventory, payload); err == nil {
			t.Fatal("duplicate evidence accepted")
		}
		must(t, importer.SealConversion(inventory))
		must(t, importer.Close())
		s := f.open(t)
		if _, err = s.Resolve("13", uuid.Nil); err != ErrAmbiguous {
			t.Fatal("ambiguous serial")
		}
		for ref, owner := range map[Digest]issuer{first: a, second: b} {
			h := crlRead(t, s, ref)
			if h.Phase != CRLSuspended || h.Recovery != c.Site.Attempt {
				t.Fatal("import opened with an unproven counter")
			}
			proposal, _ := crlPrepare(t, s, owner, ref)
			if err := s.ReserveCRL(proposal); err != ErrConflict {
				t.Fatal("allocated before proving the bound", err)
			}
			final := h.CRLCheckpoint
			final.Reserved = "14"
			must(t, s.ReconcileCRL(CRLRecovery{
				Authority: c.Site.Authority, Epoch: c.Epoch, Revision: c.Revision,
				Term: h.Term, Attempt: h.Recovery, Final: final, Evidence: inventory,
				Exclusion: digest("old owner stopped"),
			}))
		}
		got, err := s.ImportedEvidence(InventoryArchive, inventory)
		must(t, err)
		if !bytes.Equal(got, payload) || s.ImportEvidence(InventoryArchive, inventory, payload) != ErrInvalid {
			t.Fatal("invalid live archive state")
		}
		blocked, _ := plan(t, a, 58, "restricted generation")
		blocked.Publication = first
		if _, err := s.Reserve(blocked); err != ErrConflict {
			t.Fatal("retired issuer admitted", err)
		}
		must(t, s.RecordRevocation(rev))
		crlPublish(t, s, a, first)
		crlPublish(t, s, b, second)
		if crlRead(t, s, first).Published.Number != "15" || crlRead(t, s, second).Published.Number != "15" {
			t.Fatal("reused historical number")
		}
		if crlRead(t, s, first).Published.Covered != 1 || crlRead(t, s, second).Published.Covered != 0 {
			t.Fatal("revocation crossed populations")
		}
	})
}

func TestCRLPartialRollback(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		s := f.open(t)
		a := primary(t, s, f)
		ref := crlRegister(t, s, a, crlFirstURL)
		crlPublish(t, s, a, ref)
		before := crlRead(t, s, ref)
		latest := crlPublish(t, s, a, ref)
		after := crlRead(t, s, ref)
		// Restore only an old pointer on the real storage engine. Its
		// append-only successor must prevent a false current observation.
		key := s.config.index("crl-head", ref[:])
		restore := func(v CRLStatus) {
			t.Helper()
			must(t, s.run(true, func(tx transaction) error {
				return write(tx, key, v)
			}))
		}
		restore(before)
		if _, err := s.PublishedCRL(ref, clock()); err != ErrStore {
			t.Fatal("served an obsolete pointer", err)
		}
		if err := s.SuspendCRL(ref, before.Term, uuid.New()); err != ErrStore {
			t.Fatal("mutated a stale head", err)
		}
		altered := after
		altered.Published = before.Published
		restore(altered)
		if _, err := s.CRLStatus(ref); err != ErrStore {
			t.Fatal("accepted altered bytes")
		}
		restore(after)
		got, err := s.PublishedCRL(ref, clock())
		must(t, err)
		if !bytes.Equal(got, latest) {
			t.Fatal("newer evidence lost")
		}
	})
}

func TestCRLBoundaries(t *testing.T) {
	for _, bad := range []string{
		"", "/relative", "ftp://ca.example/crl", "http://user@ca.example/crl",
		"https://ca.example/crl?data", "https://ca.example/crl#anchor",
		"https://ca.example/%2e%2e/crl", "https://ca.example/../crl",
		"https://ca.example:443/crl", "https://ca.example:0/crl", "https://ca.example:99999/crl",
		"https://ca.example:044/crl", "https://bad..name/crl", "https://127.1/crl",
		"https://ca.example/a\\b", crlFirstURL + strings.Repeat("a", 2048),
	} {
		if crlURL(bad) {
			t.Errorf("accepted invalid URL %q", bad)
		}
	}
	for _, good := range []string{crlFirstURL, "http://127.0.0.1:9443/crl", "https://[::1]/a"} {
		if !crlURL(good) {
			t.Fatalf("invalid route %q", good)
		}
	}
	for _, bad := range []string{"-1", "01", "0", "1.0", "0x42", strings.Repeat("9", 48)} {
		if _, err := (CRLCheckpoint{Reserved: bad}).NextNumber(); err != ErrInvalid {
			t.Errorf("accepted invalid number %q", bad)
		}
	}
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		s := f.open(t)
		e := primary(t, s, f)
		for _, aliases := range [][]string{{crlFirstURL}, {crlNextURL, crlAlias}, {crlAlias, crlAlias}, make([]string, 16)} {
			if _, err := s.RegisterCRLScope(CRLScope{Owner: e.path, IDP: crlFirstURL, Aliases: aliases}); err != ErrInvalid {
				t.Fatal("ambiguous aliases", err)
			}
		}
		ref := crlRegister(t, s, e, crlFirstURL)
		if _, err := s.CRLForURL(crlAlias); err != ErrMissing {
			t.Fatal("fallback to another route", err)
		}
		if _, err := s.CRLDecisions(ref, 0, 0, 257); err != ErrInvalid {
			t.Fatal("unbounded page")
		}
		if _, err := s.CRLDecisions(ref, 1, 0, 1); err != ErrConflict {
			t.Fatal("future snapshot")
		}
		req, _ := crlIssue(t, s, e, ref, 50)
		for _, mutate := range []func(*RevocationRequest){
			func(v *RevocationRequest) { v.Epoch++ },
			func(v *RevocationRequest) { v.Revision++ },
			func(v *RevocationRequest) { v.Actor = Digest{} },
			func(v *RevocationRequest) { v.Authority = uuid.New() },
			func(v *RevocationRequest) { v.Reason = 7 },
			func(v *RevocationRequest) { v.Reason = 8 },
			func(v *RevocationRequest) { v.At = v.At.Add(time.Nanosecond) },
		} {
			bad := req
			mutate(&bad)
			if err := s.RecordRevocation(bad); err != ErrInvalid {
				t.Fatal("invalid revocation", err)
			}
		}
		if _, err := s.Revocation(req.Issuance); err != ErrMissing {
			t.Fatal("invalid revocation left evidence")
		}
		stale, _ := crlPrepare(t, s, e, ref)
		must(t, s.RecordRevocation(req))
		if err := s.ReserveCRL(stale); err != ErrConflict {
			t.Fatal("stale decision snapshot")
		}
		d, err := s.Revocation(req.Issuance)
		must(t, err)
		d.Request.Reason = 4
		must(t, s.run(true, func(tx transaction) error {
			return write(tx, s.config.index("crl-decision", req.Issuance[:]), d)
		}))
		if _, err = s.Revocation(req.Issuance); err != ErrStore {
			t.Fatal("accepted a substituted decision")
		}
		if _, err = s.CRLDecisions(ref, 1, 0, 1); err != ErrStore {
			t.Fatal("accepted a substituted journal entry")
		}
	})
}

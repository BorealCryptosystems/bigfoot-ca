// Copyright 2027 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func principalList(n int) []Digest {
	list := make([]Digest, n)
	for i := range list {
		list[i] = sha256.Sum256(number(uint64(i + 1)))
	}
	return list
}

// The legacy representation is the digest oracle, not the storage path.
func checkObjectSize(t *testing.T, s *Store, k []byte, data []byte) {
	t.Helper()
	must(t, s.run(false, func(tx transaction) error {
		raw, err := tx.get(k)
		if err != nil {
			return err
		}
		if len(raw) > maxRecord {
			return ErrStore
		}
		actual, err := objectBytes(tx, k)
		if err != nil {
			return err
		}
		if !bytes.Equal(actual, data) {
			return ErrStore
		}
		if len(data) <= objectPageBytes {
			return nil
		}
		var m objectManifest
		body, ok := bytes.CutPrefix(raw, []byte(objectTag))
		if !ok || canonical(body, &m) != nil || !m.valid() || m.Length != uint64(len(data)) || m.SHA256 != sha256.Sum256(data) {
			return ErrStore
		}
		storage := len(raw) + len(k)*2 + len(ownerKey(m.ID))
		for n := range m.Pages {
			key := pageKey(m.ID, n)
			v, err := tx.get(key)
			if err != nil || len(v) > objectPageBytes {
				return ErrStore
			}
			storage += len(v) + len(key)
		}
		t.Logf("logical=%d bytes physical key+value=%d bytes pages=%d digest=%x", len(data), storage, m.Pages, m.SHA256)
		return nil
	}))
}

// Reach the exact canonical size with real identities and a valid population
// name. The one extra identity proves the configured limit on the same input.
func checkRevisionAtSize(t *testing.T, size int) {
	t.Helper()
	f := initFixture(t, Bolt)
	s := f.open(t)
	e := guardIssuer(t, s, f)
	g := guardOpen(t, s)
	p := revisionInput(f, e.path)
	p.Spec.MaxPopulationPrincipals = 50000
	members := principalList(p.Spec.MaxPopulationPrincipals)
	b := &p.Spec.Bindings[0]
	b.Population = "ops"
	b.Principals = members[:1]
	first, err := json.Marshal(p)
	must(t, err)
	remaining := size - len(first)
	for _, id := range members[1:] {
		wire, err := json.Marshal(id)
		must(t, err)
		if len(wire)+1 > remaining {
			break
		}
		remaining -= len(wire) + 1 // comma and encoded identity
		b.Principals = members[:len(b.Principals)+1]
	}
	if remaining < 0 || remaining > MaxProvisionerBytes-len(b.Population) {
		t.Fatal("cannot reach canonical byte boundary")
	}
	b.Population += strings.Repeat("x", remaining)
	n := len(b.Principals)
	p.Spec.MaxPopulationPrincipals = n
	b.Principals = members[:n+1]
	if _, err := s.PrepareRevision(p, clock()); !errors.Is(err, ErrPopulationLimit) {
		t.Fatalf("excess identity accepted: %v", err)
	}
	b.Principals = members[:n]
	raw, err := json.Marshal(p)
	must(t, err)
	if len(raw) != size {
		t.Fatalf("canonical proposal is %d bytes, want %d", len(raw), size)
	}
	a := activationInput(t, s, p, e)
	checkObjectSize(t, s, s.config.index("proposal", a.Candidate[:]), raw)
	head, err := g.Activate(t.Context(), s, a)
	must(t, err)
	approved, err := s.LoadProposal(head.Candidate)
	must(t, err)
	if !approved.Spec.Equal(p.Spec) {
		t.Fatal("activated proposal differs from the approved revision")
	}
	hit, err := approved.ResolveBinding(ACME, "acme", members[n-1])
	must(t, err)
	if hit.Population != b.Population {
		t.Fatal("last principal was not selected")
	}
}

func TestLogicalRevisionBounds(t *testing.T) {
	f := initFixture(t, Bolt)
	s := f.open(t)
	for _, size := range []int{maxRecord - 1, maxRecord, maxRecord + 1, 2*maxRecord + 1} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			checkRevisionAtSize(t, size)
			b := bytes.NewBufferString("{\"assignments\":[")
			for i := 0; b.Len()+69 < size; i++ {
				if i != 0 {
					b.WriteByte(',')
				}
				fmt.Fprintf(b, "%q", fmt.Sprintf("%x", sha256.Sum256(number(uint64(i+1)))))
			}
			b.WriteString("]}")
			b.Write(bytes.Repeat([]byte(" "), size-b.Len()))
			raw := b.Bytes()
			ref, err := PolicyDocumentDigest(raw)
			must(t, err)
			key := s.config.index("plan-policy", ref[:])
			o, err := s.stageBytes(t.Context(), raw)
			must(t, err)
			must(t, o.finish(s.run(true, func(tx transaction) error { return o.publish(tx, key) })))
			checkObjectSize(t, s, key, raw)
		})
	}
	key := s.config.index("physical-limit")
	must(t, s.run(true, func(tx transaction) error { return tx.set(key, make([]byte, maxRecord)) }))
	if err := s.run(true, func(tx transaction) error { return tx.set(key, make([]byte, maxRecord+1)) }); err == nil {
		t.Fatal("oversized physical value accepted")
	}
}

func TestLogicalRevisionIntegrity(t *testing.T) {
	f := initFixture(t, Bolt)
	s := f.open(t)
	e := guardIssuer(t, s, f)
	g := guardOpen(t, s)
	p := revisionInput(f, e.path)
	p.Spec.Bindings[0].Principals = principalList(4096)
	deny := func(tx transaction, k []byte) error { return tx.del(k) }
	for _, name := range []string{"missing", "changed", "duplicate", "reordered", "extra", "wrong-manifest"} {
		t.Run(name, func(t *testing.T) {
			p.Approval = digest(name)
			p.Spec.MaxPopulationPrincipals = 8192
			p.Spec.Bindings[0].Principals = principalList(8192)
			a := activationInput(t, s, p, e)
			k := s.config.index("proposal", a.Candidate[:])
			must(t, s.run(true, func(tx transaction) error {
				data, err := tx.get(k)
				if err != nil {
					return err
				}
				var m objectManifest
				if !bytes.HasPrefix(data, []byte(objectTag)) || canonical(data[len(objectTag):], &m) != nil || m.Pages < 3 {
					return ErrStore
				}
				x, y := pageKey(m.ID, 0), pageKey(m.ID, 1)
				left, err := tx.get(x)
				if err != nil {
					return err
				}
				right, err := tx.get(y)
				if err != nil {
					return err
				}
				switch name {
				case "missing":
					return deny(tx, y)
				case "changed":
					v := bytes.Clone(right)
					v[17] ^= 1
					return tx.set(y, v)
				case "duplicate":
					return tx.set(y, left)
				case "reordered":
					saved := bytes.Clone(left)
					if err := tx.set(x, right); err != nil {
						return err
					}
					return tx.set(y, saved)
				case "extra":
					return tx.set(pageKey(m.ID, m.Pages), left)
				case "wrong-manifest":
					m.Pages++
					data, err := json.Marshal(m)
					if err != nil {
						return err
					}
					return tx.set(k, append([]byte(objectTag), data...))
				}
				return ErrInvalid
			}))
			if _, err := s.LoadProposal(a.Candidate); !errors.Is(err, ErrStore) {
				t.Fatalf("damaged proposal accepted %v", err)
			}
			if _, err := g.Activate(t.Context(), s, a); err == nil {
				t.Fatal("damaged proposal activated")
			}
			verifyInitial(t, s)
		})
	}
}

func TestLogicalRevisionInterrupted(t *testing.T) {
	f := initFixture(t, Bolt)
	s := f.open(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	b := bytes.Repeat([]byte("x"), objectPageBytes+1)
	_, err := s.stageObject(ctx, func(w io.Writer) error {
		if _, err := w.Write(b); err != nil {
			return err
		}
		cancel()
		return ctx.Err()
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected cancellation, got %v", err)
	}
	noStages := func(tx transaction) error {
		for _, ns := range []string{"object-stage", "object-page"} {
			if err := tx.walkPrefix(encode([]byte(ns)), func(_, _ []byte) error { return ErrConflict }); err != nil {
				return err
			}
		}
		return nil
	}
	must(t, s.run(false, noStages))
	if _, err = s.stageBytes(t.Context(), b); err != nil {
		t.Fatal(err)
	}
	// Intentionally leave preparation unpublished. Exclusive reopen must
	// remove it without affecting the current revision or any issuer.
	must(t, s.Close())
	s = f.open(t)
	must(t, s.run(false, noStages))
	verifyInitial(t, s)
}

func TestIssuerLargeRevision(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		s := f.open(t)
		e := guardIssuer(t, s, f)
		g := guardOpen(t, s)
		q := revisionInput(f, e.path)
		q.Spec.MaxPopulationPrincipals = 50000
		list := principalList(50001)
		b := &q.Spec.Bindings[0]
		b.Population = "ops"
		b.Principals = list
		if _, err := s.PrepareRevision(q, clock()); !errors.Is(err, ErrPopulationLimit) || !errors.Is(err, ErrInvalid) {
			t.Fatalf("over limit: %v", err)
		}
		b.Principals = list[:50000]
		must(t, ValidateRevisionSpec(q.Spec))
		b.Principals = list[:40000]
		wire, err := json.Marshal(q)
		must(t, err)
		if len(wire) <= 4<<20 {
			t.Fatal("insufficient logical size")
		}
		a := activationInput(t, s, q, e)
		if sha256.Sum256(append([]byte("bigfoot/issuer-revision/v1\x00"), wire...)) != a.Candidate {
			t.Fatal("digest changed")
		}
		checkObjectSize(t, s, s.config.index("proposal", a.Candidate[:]), wire)
		head, err := g.Activate(t.Context(), s, a)
		must(t, err)
		verify := func(s *Store) {
			t.Helper()
			current, err := s.CurrentRevision()
			must(t, err)
			if current != head {
				t.Fatal("active revision mismatch")
			}
			approved, err := s.LoadProposal(head.Candidate)
			must(t, err)
			for _, i := range []int{0, 20000, 39999} {
				hit, err := approved.ResolveBinding(ACME, "acme", list[i])
				must(t, err)
				if hit.Population != "ops" || hit.Principals[i] != list[i] {
					t.Fatal("misbound principal")
				}
			}
			if _, err := approved.ResolveBinding(ACME, "acme", list[40000]); !errors.Is(err, ErrConflict) {
				t.Fatal("unassigned principal accepted")
			}
		}
		verify(s)
		must(t, s.Close())
		s = f.open(t)
		verify(s)
		must(t, s.Close())
		archive := filepath.Join(t.TempDir(), "archive")
		restored := filepath.Join(t.TempDir(), "restored")
		limits := backupLimits()
		freeze, err := FreezeBackup(t.Context(), f.dir, archive, f.c, limits)
		must(t, err)
		cfg, err := RestoreBackup(t.Context(), archive, restored, freeze, freeze.Digest(), limits)
		must(t, err)
		rs, err := Open(restored, cfg)
		must(t, err)
		defer func() { must(t, rs.Close()) }()
		verify(rs)
		stat, err := os.Stat(filepath.Join(archive, backupLedger))
		must(t, err)
		t.Logf("backup ledger=%d bytes", stat.Size())
	})
}

func TestIssuerLargeAggregate(t *testing.T) {
	f := initFixture(t, Bolt)
	s := f.open(t)
	e := guardIssuer(t, s, f)
	g := guardOpen(t, s)
	q := revisionInput(f, e.path)
	base, err := g.Activate(t.Context(), s, activationInput(t, s, q, e))
	must(t, err)
	principals := principalList(40000)
	q.Expected, q.Previous, q.Approval = base.Number, base.Candidate, Digest{}
	q.Spec.Bindings = nil
	for i := range 10 {
		q.Spec.Bindings = append(q.Spec.Bindings, IssuerBinding{
			Protocol: ACME, Provisioner: "acme", Fixed: e.path.Generation, Population: fmt.Sprintf("group-%d", i),
			Principals: principals[i*4000 : (i+1)*4000],
		})
	}
	req := PlanRequest{Alias: "large", Authority: s.AuthorityID(), Epoch: s.Epoch(), Base: base, Intent: digest("intent")}
	plan, err := s.ReservePlan(t.Context(), req, digest("actor"))
	must(t, err)
	reviewed, err := s.FinalizePlan(t.Context(), plan.Reference, q, digest("evidence"))
	must(t, err)
	approved, err := s.ApprovePlan(t.Context(), reviewed.Reference, reviewed.Fingerprint, digest("approval"))
	must(t, err)
	head, err := g.Activate(t.Context(), s, activationInput(t, s, approved.Proposal, e))
	must(t, err)
	got, err := s.LookupPlan(req.Alias)
	must(t, err)
	if got.Receipt != head || got.Fingerprint != reviewed.Fingerprint {
		t.Fatal("approved version was not activated")
	}
	raw, err := json.Marshal(approved.Proposal)
	must(t, err)
	if len(raw) <= 4<<20 {
		t.Fatal("insufficient aggregate size")
	}
	checkObjectSize(t, s, s.config.index("proposal", head.Candidate[:]), raw)
}

// Advertised page counts are untrusted. Reject noncanonical metadata,
// overflow, unsupported versions and mismatched sizes before following it.
func FuzzRevisionManifest(f *testing.F) {
	m := objectManifest{
		ID:     [16]byte{1, 2, 3, 4, 5, 6, 78, 8, 130, 9, 10, 11, 12, 13, 14, 15},
		Pages:  2,
		Length: objectPageBytes + 1,
		SHA256: digest("seed"),
	}
	for _, count := range []uint64{2, 1, ^uint64(0)} {
		m.Pages = count
		body, err := json.Marshal(m)
		if err != nil {
			f.Fatal(err)
		}
		data := append([]byte(objectTag), body...)
		if _, err = decodeObjectManifest(data); (err == nil) != (count == 2) {
			f.Fatal("unexpected seed acceptance")
		}
		f.Add(data)
	}
	f.Add([]byte("\\x00BFO2{}"))
	f.Fuzz(func(t *testing.T, raw []byte) {
		m, err := decodeObjectManifest(raw)
		if err != nil {
			return
		}
		body, err := json.Marshal(m)
		must(t, err)
		if !bytes.Equal(raw, append([]byte(objectTag), body...)) || m.Pages < 2 ||
			m.Length <= (m.Pages-1)*objectPageBytes || m.Length > m.Pages*objectPageBytes {
			t.Fatal("invalid page boundary or encoding")
		}
	})
}

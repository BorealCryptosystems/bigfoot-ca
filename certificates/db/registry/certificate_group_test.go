// Copyright 2027 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"crypto/sha256"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
)

func populationFixture(t *testing.T, d *selectionSite) (PopulationRevision, PopulationCatalog) {
	t.Helper()
	head, c, err := d.s.CertificateGroups()
	must(t, err)
	if len(c.Groups) != 1 || c.Groups[0].ID != DefaultGroupID(d.s.AuthorityID()) || c.Groups[0].State != GroupActive {
		t.Fatal("missing protected default")
	}
	for _, name := range []string{"application", "remediation"} {
		c.Groups = append(c.Groups, CertificateGroup{
			Name: name, ID: uuid.New(), State: GroupActive,
			Access: []GroupAccess{{Protocol: Native, Provisioner: "provisioner", Binding: "all"}},
		})
	}
	return applyCatalog(t, d, head, c), c
}

func applyCatalog(t *testing.T, d *selectionSite, base PopulationRevision, c PopulationCatalog) PopulationRevision {
	t.Helper()
	ctx := t.Context()
	p, err := d.s.PreparePopulation(ctx, PopulationDraft{Base: base, Catalog: c, Action: "configure", Author: "author", Reason: "configure groups"})
	must(t, err)
	ref := p.Fingerprint()
	if _, err := d.g.ActivatePopulation(ctx, d.s, ref, "release"); err == nil {
		t.Fatal("unapproved change")
	}
	must(t, d.s.ApprovePopulation(ctx, ref, "reviewer"))
	head, err := d.g.ActivatePopulation(ctx, d.s, ref, "release")
	must(t, err)
	if head.Number != base.Number+1 || head.Digest != ref {
		t.Fatal("wrong active revision")
	}
	return head
}

func issueGroupLeaf(t *testing.T, d *selectionSite, n uint64, group string) Result {
	t.Helper()
	ctx := t.Context()
	r, body := continuityLeafPlan(t, d.e3, n, crlNextURL)
	r.Protocol = Native
	r.Order, r.Account = Digest{}, Digest{}
	r.Revision = d.head.Number
	r.Publication = d.q.Spec.Issuers[1].CRLScope
	k := choose(choice("continuity"+strconv.FormatUint(n, 10)), d.e3.path.Generation)
	if group != "" {
		k.GroupSelector = []string{group}
		k.SignedGroupSelector = []string{group}
	}
	a, err := d.g.AssignIssuer(ctx, d.s, d.head, k)
	must(t, err)
	r.Assignment = a
	r.CSRHash = k.CSRHash
	r.PopulationNotBefore = clock().Add(-time.Minute)
	r.PopulationNotAfter = clock().Add(30 * time.Minute)
	id, err := d.s.Reserve(r)
	must(t, err)
	auth := guardAuthorization(t, d.g, d.s, id)
	auth.Facts.Scope.Protocol = decision.Native
	auth.Facts.Intent = decision.Issue
	auth.Facts.Proof = decision.SignedRequest
	auth.Facts.Account = ""
	auth.Initial.Scope = auth.Facts.Scope
	auth.Current = auth.Initial
	f, err := d.g.Describe(d.s, id, d.head, guardBinding(d.s), auth)
	must(t, err)
	v, err := d.g.Commit(ctx, f, func() ([]byte, error) {
		if err := f.RecheckPopulation(ctx); err != nil {
			return nil, err
		}
		return guardSign(d.e3, body)
	})
	must(t, err)
	delivered, err := d.g.Deliver(ctx, d.s, id, r.Principal)
	must(t, err)
	if v.ID != id || delivered.ID != id || sha256.Sum256(delivered.Leaf) != v.Fingerprint {
		t.Fatal("invalid receipt")
	}
	return v
}

func TestCertificateGroupIsolation(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		d := selectionPair(t, engine)
		foreign := selectionPair(t, engine)
		head, c := populationFixture(t, d)
		_, other := populationFixture(t, foreign)
		if c.Groups[0].ID == other.Groups[0].ID {
			t.Fatal("same default in distinct authorities")
		}
		ctx := t.Context()
		for _, bad := range []PopulationCatalog{
			other, {Authority: c.Authority, Groups: c.Groups[1:]},
			{Authority: c.Authority, Groups: []CertificateGroup{{Name: "default", ID: c.Groups[0].ID, State: GroupArchived}}},
		} {
			if _, err := d.s.PreparePopulation(ctx, PopulationDraft{Action: "configure", Base: head, Catalog: bad, Author: "admin", Reason: "bad"}); err == nil {
				t.Fatal("invalid catalog accepted")
			}
		}
		for _, bad := range [][]string{{}, {""}, {"all"}, {"unknown"}, {"application", "application"}, {" application"}, {"\ufffd"}} {
			k := choice("bad")
			k.GroupSelector = bad
			k.SignedGroupSelector = bad
			if _, err := d.g.AssignIssuer(ctx, d.s, d.head, k); err == nil {
				t.Fatal("accepted malformed choice", bad)
			}
		}
		k := choice("bad")
		k.GroupSelector = []string{"application"}
		k.SignedGroupSelector = []string{"default"}
		if _, err := d.g.AssignIssuer(ctx, d.s, d.head, k); err == nil {
			t.Fatal("substituted signed group")
		}
		d.activate(t)
		must(t, d.s.Close())
		s := d.site.open(t)
		after, loaded, err := s.CertificateGroups()
		must(t, err)
		if after != head || loaded.Groups[1].ID != c.Groups[1].ID {
			t.Fatal("group changed across issuer revision or restart")
		}
	})
}

func TestCertificateGroupMovement(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		d := selectionPair(t, engine)
		head, c := populationFixture(t, d)
		ctx := t.Context()
		a := issueGroupLeaf(t, d, 103, "application")
		b := issueGroupLeaf(t, d, 104, "")
		draft := PopulationDraft{
			Base: head, Catalog: c, Action: "move", Author: "operator", Reason: "move exact leaf",
			Target: c.Groups[2].ID, Fingerprints: []Digest{a.Fingerprint},
		}
		plan, err := d.s.PreparePopulation(ctx, draft)
		must(t, err)
		ref := plan.Fingerprint()
		must(t, d.s.ApprovePopulation(ctx, ref, "approver"))
		extra := issueGroupLeaf(t, d, 105, "application")
		draft.Fingerprints = []Digest{extra.Fingerprint}
		other, err := d.s.PreparePopulation(ctx, draft)
		must(t, err)
		must(t, d.s.ApprovePopulation(ctx, other.Fingerprint(), "approver"))
		activated, err := d.g.ActivatePopulation(ctx, d.s, ref, "publisher")
		must(t, err)
		if _, err = d.g.ActivatePopulation(ctx, d.s, other.Fingerprint(), "publisher"); err == nil {
			t.Fatal("stale movement")
		}
		repeated, err := d.g.ActivatePopulation(ctx, d.s, ref, "publisher")
		must(t, err)
		if repeated != activated {
			t.Fatal("duplicate movement")
		}
		for _, want := range []struct {
			leaf             Result
			initial, current int
		}{{a, 1, 2}, {b, 0, 0}, {extra, 1, 1}} {
			m, err := d.s.Membership(want.leaf.Fingerprint)
			must(t, err)
			if m.Assigned != c.Groups[want.initial].ID || m.Origin != m.Assigned || m.Current != c.Groups[want.current].ID || m.Revision != activated {
				t.Fatal("membership mismatch", m)
			}
		}
		c.Groups[1].Name = "renamed"
		activated = applyCatalog(t, d, activated, c)
		m, err := d.s.Membership(a.Fingerprint)
		must(t, err)
		if m.Current != c.Groups[2].ID || m.Origin != c.Groups[1].ID {
			t.Fatal("lost prior movement")
		}
		if m.Decisions == nil || m.Decisions.Current.Group != c.Groups[1].ID.String() || m.Decisions.Revision != head.Digest {
			t.Fatal("issuance decision was replaced by a later administrative decision")
		}
		c.Groups[1].State = GroupArchived
		if _, err = d.s.PreparePopulation(ctx, PopulationDraft{Base: activated, Catalog: c, Action: "configure", Author: "admin", Reason: "archive"}); err == nil {
			t.Fatal("orphaned a return target")
		}
		must(t, d.s.Close())
		archive := filepath.Join(t.TempDir(), "archive")
		dst := filepath.Join(t.TempDir(), "restored")
		limits := backupLimits()
		frozen, err := FreezeBackup(ctx, d.site.dir, archive, d.site.c, limits)
		must(t, err)
		config, err := RestoreBackup(ctx, archive, dst, frozen, frozen.Digest(), limits)
		must(t, err)
		reopened, err := Open(dst, config)
		must(t, err)
		defer func() { must(t, reopened.Close()) }()
		restored, err := reopened.Membership(a.Fingerprint)
		must(t, err)
		if restored.Revision != activated || restored.Current != m.Current || restored.Origin != m.Origin || restored.Decisions == nil || restored.Decisions.Revision != head.Digest {
			t.Fatal("restoration lost group history")
		}
		review, err := reopened.PopulationReview(ctx, ref, 0, 10)
		must(t, err)
		if review.Activated == nil || len(review.Moves) != 1 || review.Moves[0].Fingerprint != a.Fingerprint {
			t.Fatal("restoration lost movement proof")
		}
	})
}

// TestCertificateGroupCapacity deliberately crosses the historical list
// limit with signed certificates and one authenticated principal.
func TestCertificateGroupCapacity(t *testing.T) {
	d := selectionPair(t, Bolt)
	head, c := populationFixture(t, d)
	expected := make(map[Digest]bool, 4097)
	for i := range 4097 {
		leaf := issueGroupLeaf(t, d, uint64(100+i), "application")
		expected[leaf.Fingerprint] = true
	}
	current, after, err := d.s.CertificateGroups()
	must(t, err)
	if current != head || publicHash(after) != publicHash(c) {
		t.Fatal("group policy changed during issuance")
	}
	var cursor MemberCursor
	var count int
	for {
		page, err := d.s.GroupMembers(t.Context(), c.Groups[1].ID, cursor, 256)
		must(t, err)
		for _, row := range page.Entries {
			if !expected[row.Fingerprint] || row.Current != c.Groups[1].ID {
				t.Fatal("unexpected or repeated leaf")
			}
			delete(expected, row.Fingerprint)
			count++
		}
		if page.Next == (MemberCursor{}) {
			break
		}
		cursor = page.Next
	}
	if count != 4097 || len(expected) != 0 {
		t.Fatal("incomplete group", count)
	}
	t.Logf("signed certificates=%d, groups=%d, revision=%d", count, len(c.Groups), current.Number)
}

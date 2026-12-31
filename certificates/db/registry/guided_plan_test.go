// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/google/uuid"
)

// Exercise the registry's trusted binding contract with a real signer.
// This checks the durable comparison, not a hardware integration.
func TestGuidedPlanProviderBinding(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		s := f.open(t)
		e := guardIssuer(t, s, f)
		g := guardOpen(t, s)
		ctx := t.Context()
		a := activationInput(t, s, revisionInput(f, e.path), e)
		a.Signers[0].PortableToken = true
		a.Signers[0].Provider = digest("instance A")
		head, err := g.Activate(ctx, s, a)
		must(t, err)
		a.Expected = head
		a.Signers[0].Provider = digest("instance B")
		must(t, g.CheckCurrent(ctx, s, a))
		a.Signers[0].PortableToken = false
		if err := g.CheckCurrent(ctx, s, a); err == nil {
			t.Fatal("legacy provider substituted")
		}
		a.Signers[0].PortableToken = true
		a.Signers[0].KeyRef = digest("different selection")
		if err := g.CheckCurrent(ctx, s, a); err == nil {
			t.Fatal("key changed")
		}
	})
}

// No historical pointer is synthesized. Every state change is a new
// approval and passes through the same guard as normal activation.
func TestGuidedPlanRetirement(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		s := f.open(t)
		e := guardIssuer(t, s, f)
		scope := crlRegister(t, s, e, crlFirstURL)
		g := guardOpen(t, s)
		ctx := t.Context()
		q := revisionInput(f, e.path)
		q.Spec.Issuers[0].CRLScope = scope
		publishForActivation(t, g, s, e, scope, Digest{})
		head, err := g.Activate(ctx, s, activationInput(t, s, q, e))
		must(t, err)
		var history []GuidedPlan
		advance := func(alias string, state decision.IssuerState, signers ...issuer) {
			req := PlanRequest{
				Alias: alias, Authority: s.AuthorityID(), Epoch: s.Epoch(),
				Base: head, Intent: digest(alias),
			}
			draft, err := s.ReservePlan(ctx, req, digest("operator"))
			must(t, err)
			q.Expected, q.Previous, q.Approval = head.Number, head.Candidate, Digest{}
			q.Spec.Issuers[0].State = state
			if state == decision.Retired {
				if _, err := s.FinalizePlan(ctx, draft.Reference, q, digest(alias)); err == nil {
					t.Fatal("retirement without evidence")
				}
				q.Closures = []Closure{{
					Generation: e.path.Generation, Certificates: digest("certificates"),
					Commitments: digest("commitments"), Publication: digest("publication"),
				}}
			}
			final, err := s.FinalizePlan(ctx, draft.Reference, q, digest(alias))
			must(t, err)
			for _, prior := range history {
				if _, err := s.ApprovePlan(ctx, final.Reference, prior.Fingerprint, digest("operator")); err != ErrConflict {
					t.Fatal("reused previous consent", err)
				}
			}
			approved, err := s.ApprovePlan(ctx, final.Reference, final.Fingerprint, digest("operator"))
			must(t, err)
			head, err = g.Activate(ctx, s, activationInput(t, s, approved.Proposal, signers...))
			must(t, err)
			saved, err := s.LookupPlan(alias)
			must(t, err)
			if saved.Receipt != head {
				t.Fatal("receipt does not identify cutover")
			}
			history = append(history, saved)
		}
		advance("restrict", decision.Restricted, e)
		q.Spec.Bindings = nil
		advance("revoke-only", decision.RevocationOnly, e)
		advance("retire", decision.Retired)
		if err := s.CheckSignerAccess(e.path); err != ErrConflict {
			t.Fatal("retired key available", err)
		}
		for _, prior := range history {
			receipt, err := s.LookupPlan(prior.Request.Alias)
			must(t, err)
			if receipt.Receipt != prior.Receipt {
				t.Fatal("missing historical plan")
			}
		}
		active, err := s.CurrentRevision()
		must(t, err)
		if active != head {
			t.Fatal("history reactivated earlier generation")
		}
	})
}

// Independent vectors for the pre-plan proposal and the reviewed public
// content. Fields, order, domain separators and nil slices are significant.
func TestGuidedPlanVectors(t *testing.T) {
	id := func(n byte) uuid.UUID { return uuid.UUID{15: n} }
	p := Proposal{
		Authority: id(1), Epoch: 1, Expected: 2, Previous: Digest{1}, Policy: Digest{2}, Approval: Digest{3},
		Participants: []uuid.UUID{id(3)},
		Spec: RevisionSpec{
			Issuers: []IssuerSpec{{
				Path:    Path{Generation: id(2), Version: Digest{4}, Chain: Digest{5}},
				Profile: decision.Algorithm{Name: "ECDSA", Curve: "P-256"},
				KeyRef:  Digest{6}, State: decision.Active,
			}},
			Bindings: []IssuerBinding{{Protocol: ACME, Provisioner: "example", Fixed: id(2)}},
		},
	}
	legacy, err := p.Digest()
	must(t, err)
	if hex.EncodeToString(legacy[:]) != "430c37791a391496a9c8599d8b0a35ac7ebb0f263ed2103afca503a802c8d372" {
		t.Fatal("legacy encoding changed")
	}
	p.Plan = &PlanReference{ID: id(4), Version: 1}
	p.Approval = Digest{}
	v := planContent{
		Request: PlanRequest{
			Alias: "E2", Authority: id(1), Epoch: 1,
			Base: Revision{Number: 2, Candidate: Digest{1}}, Intent: Digest{7},
		},
		Evidence: Digest{8},
		Proposed: reviewProposalV1(p),
	}
	fingerprint, err := v.fingerprint()
	must(t, err)
	if hex.EncodeToString(fingerprint[:]) != "829566db152f2ec98c07e7971be60c10294f8c5a2f5b811ebbd336b9da1602dc" {
		t.Fatal("review encoding changed")
	}
	// Include the optional replica and end-of-life evidence in the wire vector.
	q := &v.Proposed
	q.Replicas = &ReplicaRequirement{Members: []uuid.UUID{id(7), id(8)}, MaxAgeSeconds: 30}
	stopping, retired := q.Spec.Issuers[0], q.Spec.Issuers[0]
	stopping.Path.Generation, stopping.KeyRef, stopping.CRLScope, stopping.State = id(5), Digest{10}, Digest{12}, decision.RevocationOnly
	retired.Path.Generation, retired.KeyRef, retired.CRLScope, retired.State = id(6), Digest{11}, Digest{13}, decision.Retired
	q.Spec.Issuers = append(q.Spec.Issuers, stopping, retired)
	q.Reversible = []uuid.UUID{id(5)}
	q.Closures = []Closure{{Generation: id(6), Certificates: Digest{14}, Commitments: Digest{15}, Publication: Digest{16}}}
	fingerprint, err = v.fingerprint()
	must(t, err)
	if hex.EncodeToString(fingerprint[:]) != "1840ecad244b44cb1f9e20a2cccd7ffc946c86a7378bcac7b8dfcc46b853f558" {
		t.Fatal("replica or retirement encoding changed")
	}
	if !validPlanAlias(strings.Repeat("a", 256)) || validPlanAlias(strings.Repeat("a", 257)) {
		t.Fatal("alias size boundary changed")
	}
}

func TestGuidedPlanCAS(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		s := f.open(t)
		e := guardIssuer(t, s, f)
		g := guardOpen(t, s)
		ctx := t.Context()
		q := revisionInput(f, e.path)
		base, err := g.Activate(ctx, s, activationInput(t, s, q, e))
		must(t, err)
		q.Expected, q.Previous, q.Approval = base.Number, base.Candidate, Digest{}
		actor := digest("requester")
		req := PlanRequest{Alias: "move-E2", Authority: s.AuthorityID(), Epoch: s.Epoch(), Base: base, Intent: digest("move")}
		for _, alias := range []string{"", ".", "..", "E1/file", "x\ny", "E1%2f", "E1\\a", strings.Repeat("a", MaxProvisionerBytes+1)} {
			bad := req
			bad.Alias = alias
			if _, err := s.ReservePlan(ctx, bad, actor); err != ErrInvalid {
				t.Fatal("invalid alias", err)
			}
			if _, err := s.LookupPlan(alias); err != ErrInvalid {
				t.Fatal("invalid lookup", err)
			}
		}
		reserve, err := s.ReservePlan(ctx, req, actor)
		must(t, err)
		again, err := s.ReservePlan(ctx, req, actor)
		must(t, err)
		if reserve.Reference != again.Reference {
			t.Fatal("reservation changed")
		}
		bad := req
		bad.Intent = digest("other")
		if _, err = s.ReservePlan(ctx, bad, actor); !errors.Is(err, ErrConflict) {
			t.Fatal("alias overwritten", err)
		}
		first, err := s.FinalizePlan(ctx, reserve.Reference, q, digest("first"))
		must(t, err)
		same, err := s.FinalizePlan(ctx, reserve.Reference, q, digest("first"))
		must(t, err)
		if same.Fingerprint != first.Fingerprint || present(first.Proposal.Approval) || present(first.Candidate) {
			t.Fatal("premature approval or unstable fingerprint")
		}
		wrong := first.Reference
		wrong.ID = uuid.New()
		if _, err = s.ApprovePlan(ctx, wrong, first.Fingerprint, actor); err == nil {
			t.Fatal("wrong operation")
		}
		if _, err = s.ApprovePlan(ctx, first.Reference, digest("other"), actor); err != ErrConflict {
			t.Fatal("unreviewed plan accepted", err)
		}
		if _, err = s.ApprovePlan(ctx, first.Reference, first.Fingerprint, Digest{}); err != ErrInvalid {
			t.Fatal("missing principal", err)
		}
		approved, err := s.ApprovePlan(ctx, first.Reference, first.Fingerprint, digest("authorizer"))
		must(t, err)
		if approved.Fingerprint == approved.Proposal.Approval || approved.Candidate == approved.Fingerprint || approved.Candidate == approved.Proposal.Approval {
			t.Fatal("approval identities conflated")
		}
		old := activationInput(t, s, approved.Proposal, e)
		if old.Candidate != approved.Candidate {
			t.Fatal("candidate changed")
		}
		updated, err := s.FinalizePlan(ctx, first.Reference, q, digest("corrected"))
		must(t, err)
		if updated.Reference.Version != 2 || updated.Fingerprint == first.Fingerprint || present(updated.Candidate) {
			t.Fatal("prior approval inherited")
		}
		if _, err = s.ApprovePlan(ctx, updated.Reference, first.Fingerprint, actor); err != ErrConflict {
			t.Fatal("stale fingerprint accepted", err)
		}
		if err = s.CheckRevisionBase(approved.Proposal); err != ErrConflict {
			t.Fatal("old version still valid", err)
		}
		if _, err = g.Activate(ctx, s, old); err != ErrConflict {
			t.Fatal("superseded proposal activated", err)
		}
		if _, err = s.FinalizePlan(ctx, first.Reference, q, digest("third")); err != ErrConflict {
			t.Fatal("stale writer accepted", err)
		}
		current, err := s.ApprovePlan(ctx, updated.Reference, updated.Fingerprint, actor)
		must(t, err)
		losing := req
		losing.Alias = "competing"
		other, err := s.ReservePlan(ctx, losing, actor)
		must(t, err)
		other, err = s.FinalizePlan(ctx, other.Reference, q, digest("different"))
		must(t, err)
		activated, err := g.Activate(ctx, s, activationInput(t, s, current.Proposal, e))
		must(t, err)
		if _, err = s.ApprovePlan(ctx, other.Reference, other.Fingerprint, actor); err != ErrConflict {
			t.Fatal("old base accepted", err)
		}
		if _, err = s.FinalizePlan(ctx, current.Reference, q, digest("after commit")); err != ErrConflict {
			t.Fatal("committed plan overwritten", err)
		}
		q.Expected, q.Previous, q.Approval = activated.Number, activated.Candidate, digest("next")
		later, err := g.Activate(ctx, s, activationInput(t, s, q, e))
		must(t, err)
		observed, err := s.ApprovePlan(ctx, current.Reference, current.Fingerprint, digest("reader"))
		must(t, err)
		if observed.Receipt != activated || observed.Proposal.Approval != current.Proposal.Approval {
			t.Fatal("historical approval or receipt changed")
		}
		head, err := s.CurrentRevision()
		must(t, err)
		if head != later {
			t.Fatal("readback rolled back the head")
		}
		must(t, s.Close())
		s = f.open(t)
		found, err := s.LookupPlan(req.Alias)
		must(t, err)
		if found.Receipt != activated {
			t.Fatal("receipt lost after reopen")
		}
	})
}

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
	"github.com/google/uuid"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

type handoverCase struct {
	c       continuityCase
	g       *Guard
	active  Activation
	pending RevocationRequest
	input   Activation
	preview PublicationAuthorization
	tbs     []byte
}

func preflightHandover(t *testing.T, s *Store, site fixture, partition bool) handoverCase {
	t.Helper()
	c := newContinuityCase(t, s, site, partition)
	pending, body := continuityLeafPlan(t, c.source, 18, crlFirstURL)
	pending.Publication = c.req.SourceScope
	id, err := s.Reserve(pending)
	must(t, err)
	must(t, s.Complete(id, sign(t, c.source, body), clock()))
	c.proof.SourceUses++
	g := guardOpen(t, s)
	before := publishForActivation(t, g, s, c.source, c.req.SourceScope, Digest{})
	q := revisionInput(site, c.source.path)
	q.Spec.Issuers[0].CRLScope = c.req.SourceScope
	active := activationInput(t, s, q, c.source)
	head, err := g.Activate(t.Context(), s, active)
	must(t, err)
	active.Expected = head
	c.req.Revision = head.Number
	_, scope, err := s.ContinuityTarget(c.req)
	must(t, err)
	q.Expected = head.Number
	q.Previous = head.Candidate
	q.Spec.Issuers[0].State = decision.RevocationOnly
	q.Spec.Issuers = append(q.Spec.Issuers, IssuerSpec{
		Path: c.target.path, Profile: q.Spec.Issuers[0].Profile, CRLScope: scope,
		KeyRef: c.req.KeyRef, State: decision.Active, ContinuityFrom: c.source.path.Generation,
	})
	q.Spec.Bindings[0].Fixed = c.req.Target
	ref, err := q.Digest()
	must(t, err)
	old := crlRead(t, s, c.req.SourceScope)
	c.oldList, err = s.PublishedCRL(c.req.SourceScope, clock())
	must(t, err)
	c.proof.PreviousWriter = before.Reservation.Producer
	c.proof.Candidate = ref
	c.proof.SourceChange = old.Change
	entries, err := s.CRLDecisions(old.Scope, old.Sequence, 0, 32)
	must(t, err)
	if !partition {
		trial := old
		trial.Policy.Owner = c.target.path
		_, body := crlPlan(t, s, c.target, trial, entries)
		c.proof.TrialCRL = sign(t, c.target, body)
	} else {
		entries = nil
	}
	// Recheck both populations after the guarded bootstrap refresh.
	oldChain := Chain{DER: [][]byte{c.parent.cert.Raw, c.source.cert.Raw}}
	newChain := Chain{DER: [][]byte{c.parent.cert.Raw, c.target.cert.Raw}}
	for _, pair := range []struct {
		chain           Chain
		leaf, good, bad []byte
	}{
		{oldChain, c.oldLeaf, c.oldList, c.proof.TrialCRL},
		{newChain, c.proof.TrialLeaf, c.proof.TrialCRL, c.oldList},
	} {
		leaf, err := continuityLeaf(pair.chain, pair.leaf, clock())
		must(t, err)
		_, err = leaf.CheckPublication(pair.good, clock(), nil)
		must(t, err)
		if _, err = leaf.CheckPublication(pair.bad, clock(), nil); err == nil {
			t.Fatal("wrong list accepted")
		}
	}
	for i := range c.proof.Readings {
		r := &c.proof.Readings[i]
		r.Candidate = ref
		r.Accepted, r.Rejected = sha256.Sum256(c.oldList), sha256.Sum256(c.proof.TrialCRL)
		if r.Leaf == sha256.Sum256(c.proof.TrialLeaf) {
			r.Accepted, r.Rejected = r.Rejected, r.Accepted
		}
		r.Report = publicHash(*r)
	}
	_, err = s.PrepareContinuity(c.req, c.proof, clock())
	must(t, err)
	input := activationInput(t, s, q, c.source, c.target)
	h, grant, err := s.ContinuityPublication(ref, c.target.path)
	must(t, err)
	if present(grant) {
		t.Fatal("unconfirmed preview")
	}
	preview, _ := crlPublishGrant(t, s, c.source, c.req.SourceScope)
	preview.Facts.Scope.Generation = c.req.Target
	preview.Policy.Scope = preview.Facts.Scope
	preview.Policy.Issuer.PublishCRL = decision.Allow
	preview.Provider = c.req.KeyRef
	preview.Candidate = ref
	r, body := crlPlan(t, s, c.target, h, entries)
	r.Revision = head.Number
	preview.Reservation = r
	return handoverCase{c: c, g: g, active: active, pending: RevocationRequest{
		Issuance: id, Authority: c.req.Authority, Epoch: c.req.Epoch, Revision: head.Number + 1,
		At: clock(), Reason: 3, Actor: digest("manager"), Proof: digest("revoke mandate"),
	}, input: input, preview: preview, tbs: body}
}

func (x handoverCase) confirm(t *testing.T, s *Store) (Activation, []byte) {
	t.Helper()
	c, g, a := x.c, x.g, x.preview
	der := crlGuardSign(t, g, s, c.target, a, x.tbs)
	seen := map[string][]byte{}
	for _, url := range append([]string{c.req.IDP}, c.req.Aliases...) {
		view, err := g.ReadbackCRL(s, a, url)
		must(t, err)
		if !bytes.Equal(view, der) {
			t.Fatal("private readback changed")
		}
		seen[url] = view
	}
	must(t, g.ConfirmCRL(t.Context(), s, a, seen))
	replayed, err := g.ReadbackCRL(s, a, c.req.IDP)
	must(t, err)
	if !bytes.Equal(replayed, der) {
		t.Fatal("different bytes after lost acknowledgement")
	}
	status, auth, err := s.ContinuityPublication(a.Candidate, c.target.path)
	must(t, err)
	if !present(auth) || status.Published.Fingerprint != sha256.Sum256(der) {
		t.Fatal("lost confirmation")
	}
	transfer := ContinuityTransfer{
		Target: c.target.path, Candidate: a.Candidate, Authorization: auth,
		Actor: digest("publisher administrator"), Exclusion: digest("production writer exclusion"),
		Readings: slices.Clone(c.proof.Readings),
	}
	// Verify both real chains and the exact list selected by each
	// locally exercised profile before building its evidence reference.
	newList, err := composite.VerifyIssuerCRL(c.target.cert.Raw, der, c.req.IDP, clock())
	must(t, err)
	for _, endpoint := range []struct {
		issuer   issuer
		leaf     []byte
		previous bool
	}{
		{c.source, c.oldLeaf, true}, {c.target, c.proof.TrialLeaf, false},
	} {
		chain := Chain{DER: [][]byte{c.parent.cert.Raw, endpoint.issuer.cert.Raw}}
		leaf, err := continuityLeaf(chain, endpoint.leaf, clock())
		must(t, err)
		switch {
		case endpoint.previous && c.req.Mode == ContinuousList:
			// The direct-only client cannot switch CRL keys. Here an
			// explicit pinned successor is the designated list signer.
			current, err := identity.ParseDN(c.target.cert.RawSubject)
			must(t, err)
			original, err := identity.ParseDN(c.source.cert.RawSubject)
			must(t, err)
			historical, err := x509.ParseCertificate(c.oldLeaf)
			must(t, err)
			if !current.Equal(original) || len(newList.RevokedCertificateEntries) != 1 ||
				historical.SerialNumber.Cmp(newList.RevokedCertificateEntries[0].SerialNumber) != 0 ||
				!slices.Equal(historical.CRLDistributionPoints, []string{c.req.IDP}) {
				t.Fatal("predecessor omitted")
			}
			if _, err = leaf.CheckPublication(c.oldList, clock(), newList.Number); err == nil {
				t.Fatal("accepted obsolete list")
			}
		case endpoint.previous:
			result, err := leaf.CheckPublication(c.oldList, clock(), nil)
			must(t, err)
			if !result.Present {
				t.Fatal("old serial absent")
			}
			if _, err = leaf.CheckPublication(der, clock(), nil); err == nil {
				t.Fatal("crossed partitions")
			}
		default:
			result, err := leaf.CheckPublication(der, clock(), nil)
			must(t, err)
			if result.Present {
				t.Fatal("incorrect revocation")
			}
			if _, err = leaf.CheckPublication(c.oldList, clock(), nil); err == nil {
				t.Fatal("wrong list")
			}
		}
	}
	for i := range transfer.Readings {
		r := &transfer.Readings[i]
		r.Accepted = sha256.Sum256(der)
		r.Rejected = sha256.Sum256(c.oldList)
		if r.Leaf == sha256.Sum256(c.oldLeaf) && c.req.Mode == PartitionedLists {
			r.Accepted, r.Rejected = r.Rejected, r.Accepted
		}
		r.Report = publicHash(*r)
	}
	input := x.input
	input.Continuity = []ContinuityTransfer{transfer}
	return input, der
}

func TestContinuityTransfer(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		for _, partition := range []bool{false, true} {
			t.Run(strconv.FormatBool(partition), func(t *testing.T) {
				f := initFixture(t, engine)
				s := f.open(t)
				x := preflightHandover(t, s, f, partition)
				c, g := x.c, x.g
				input, der := x.confirm(t, s)
				must(t, g.CheckCurrent(t.Context(), s, x.active))
				prior, err := g.DistributionCRL(s, crlFirstURL)
				must(t, err)
				if !bytes.Equal(prior, c.oldList) {
					t.Fatal("preview replaced original")
				}
				if partition {
					if _, err = g.DistributionCRL(s, c.req.IDP); err == nil {
						t.Fatal("preview became public")
					}
				}
				for _, without := range []func(*ContinuityTransfer){
					func(v *ContinuityTransfer) { v.Exclusion = Digest{} },
					func(v *ContinuityTransfer) { v.Actor = Digest{} },
					func(v *ContinuityTransfer) { v.Authorization = digest("foreign authorization") },
					func(v *ContinuityTransfer) { v.Readings = v.Readings[1:] },
					func(v *ContinuityTransfer) { v.Readings[0].Accepted = v.Readings[0].Rejected },
					func(v *ContinuityTransfer) { v.Readings[0] = v.Readings[1] },
				} {
					bad := input
					row := input.Continuity[0]
					row.Readings = slices.Clone(row.Readings)
					without(&row)
					bad.Continuity = []ContinuityTransfer{row}
					if _, err = g.Activate(t.Context(), s, bad); err == nil {
						t.Fatal("unproved transfer")
					}
					if current, err := s.CurrentRevision(); err != nil || current != x.active.Expected {
						t.Fatal("partial activation")
					}
				}
				must(t, g.ValidateActivation(t.Context(), s, input))
				preview, err := s.ContinuitySummary(input.Candidate, c.req.Target)
				must(t, err)
				if preview.From != c.req.Source.Generation || !present(preview.TrialLeaf) || !present(preview.TrialList) || !present(preview.Inventory) || !present(preview.Dossier) {
					t.Fatal("incomplete transfer preflight")
				}
				head, err := g.Activate(t.Context(), s, input)
				must(t, err)
				must(t, s.Close())
				s = f.open(t)
				g = guardOpen(t, s)
				input.Expected = head
				input.Continuity = nil
				must(t, g.CheckCurrent(t.Context(), s, input))
				active, err := s.ContinuitySummary(input.Candidate, c.req.Target)
				must(t, err)
				if active != preview {
					t.Fatal("continuity summary changed across restart")
				}
				served, err := g.DistributionCRL(s, c.req.IDP)
				must(t, err)
				if !bytes.Equal(der, served) {
					t.Fatal("incorrect signed bytes")
				}
				list, err := composite.VerifyIssuerCRL(c.target.cert.Raw, served, c.req.IDP, clock())
				must(t, err)
				old, err := s.Revocation(c.issued)
				must(t, err)
				if old.Generation != c.source.path.Generation {
					t.Fatal("rewrote original decision")
				}
				if partition {
					before, err := g.DistributionCRL(s, crlFirstURL)
					must(t, err)
					if len(list.RevokedCertificateEntries) != 0 || !bytes.Equal(before, c.oldList) {
						t.Fatal("crossed partitions")
					}
				} else if len(list.RevokedCertificateEntries) != 1 || list.RevokedCertificateEntries[0].SerialNumber.String() != old.Serial {
					t.Fatal("lost prior population")
				}
				next, _ := continuityLeafPlan(t, c.target, 19, c.req.IDP)
				next.Revision = head.Number
				next.Publication = x.preview.Reservation.Scope
				next.Provisioner = digest("acme")
				must(t, g.AssignOrder(t.Context(), s, head, "acme", func(assignment Assignment) error {
					next.Assignment = assignment
					return nil
				}))
				collision := next
				collision.Serial = "16"
				if _, err = s.Reserve(collision); err != ErrConflict {
					t.Fatal("rehearsal serial reused", err)
				}
				collision.Serial = "15"
				if _, err = s.Reserve(collision); err != ErrConflict {
					t.Fatal("old issuer serial reused", err)
				}
				if _, err = s.Reserve(next); err != nil {
					t.Fatal("new generation did not assume issuing rights", err)
				}
				grant := crlRevokeGrant(t, s, x.pending)
				recorded, err := g.Revoke(t.Context(), s, grant)
				must(t, err)
				if recorded.Sequence != 2 || recorded.Generation != c.source.path.Generation || recorded.Scope != c.req.SourceScope {
					t.Fatal("old leaf sent to wrong population")
				}
				producer := c.target
				if partition {
					producer = c.source
				}
				a, tbs := crlPublishGrant(t, s, producer, c.req.SourceScope)
				a.Reservation.Revision = head.Number
				if partition {
					a.Facts.State = decision.RevocationOnly
				}
				fresh := crlGuardSign(t, g, s, producer, a, tbs)
				must(t, g.ConfirmCRL(t.Context(), s, a, map[string][]byte{crlFirstURL: fresh, crlAlias: fresh}))
				renewed, err := composite.VerifyIssuerCRL(producer.cert.Raw, fresh, crlFirstURL, clock())
				must(t, err)
				if len(renewed.RevokedCertificateEntries) != 2 || renewed.RevokedCertificateEntries[1].SerialNumber.String() != recorded.Serial {
					t.Fatal("missing historical revocation")
				}
				must(t, s.run(false, func(tx transaction) error {
					return s.checkClosure(tx, c.req.Source.Generation, c.req.SourceScope, clock().Add(31*time.Minute))
				}))
				must(t, s.Close())
				dir := t.TempDir()
				archive, target := filepath.Join(dir, "frozen"), filepath.Join(dir, "target")
				frozen, err := FreezeBackup(t.Context(), f.dir, archive, f.c, backupLimits())
				must(t, err)
				id := uuid.New()
				must(t, BeginRestore(t.Context(), archive, target, frozen, id, backupLimits()))
				_, err = ResumeRestore(t.Context(), target, restoreEvidence(frozen, frozen, id), backupLimits())
				must(t, err)
				s = f.open(t)
				g = guardOpen(t, s)
				must(t, g.CheckCurrent(t.Context(), s, input))
				must(t, s.run(true, func(tx transaction) error {
					key := s.config.index("continuity-transfer", c.target.path.Generation[:])
					return write(tx, key, ContinuityTransfer{})
				}))
				if err = g.CheckCurrent(t.Context(), s, input); err == nil {
					t.Fatal("missing handover evidence accepted")
				}
			})
		}
	})
}

func TestContinuityProducerLost(t *testing.T) {
	for _, partition := range []bool{false, true} {
		t.Run(strconv.FormatBool(partition), func(t *testing.T) {
			site := initFixture(t, Bolt)
			s := site.open(t)
			x := preflightHandover(t, s, site, partition)
			g, a := x.g, x.preview
			calls := 0
			callback := func() ([]byte, error) {
				calls++
				if _, err := guardSign(x.c.target, x.tbs); err != nil {
					t.Fatal(err)
				}
				return nil, ErrUncertain
			}
			if _, err := g.SignCRL(t.Context(), s, a, callback); err != ErrUncertain || calls != 1 {
				t.Fatal("lost signature incorrectly handled", err)
			}
			must(t, s.Close())
			s = site.open(t)
			g = guardOpen(t, s)
			must(t, g.CheckCurrent(t.Context(), s, x.active))
			if _, err := g.SignCRL(t.Context(), s, a, callback); err == nil || calls != 1 {
				t.Fatal("replayed lost signature")
			}
			actor, proof := digest("recovery operator"), digest("provider stopped")
			if err := g.AbandonContinuity(t.Context(), s, x.c.target.path, a.Candidate, actor, Digest{}); err == nil {
				t.Fatal("missing exclusion accepted")
			}
			must(t, g.AbandonContinuity(t.Context(), s, x.c.target.path, a.Candidate, actor, proof))
			must(t, g.AbandonContinuity(t.Context(), s, x.c.target.path, a.Candidate, actor, proof))
			if _, err := g.SignCRL(t.Context(), s, a, callback); err == nil || calls != 1 {
				t.Fatal("revived abandoned preview")
			}
			restored, err := g.DistributionCRL(s, crlFirstURL)
			must(t, err)
			if !bytes.Equal(restored, x.c.oldList) {
				t.Fatal("old public pointer changed")
			}
			if !partition {
				h := crlRead(t, s, x.c.req.SourceScope)
				if h.Reserved != a.Reservation.Number || h.Policy.Owner != x.c.source.path {
					t.Fatal("lost consumption or changed owner")
				}
			}
			must(t, g.CheckCurrent(t.Context(), s, x.active))
		})
	}
}

func TestContinuityDecisionInvalidates(t *testing.T) {
	for _, partition := range []bool{false, true} {
		t.Run(strconv.FormatBool(partition), func(t *testing.T) {
			f := initFixture(t, Bolt)
			s := f.open(t)
			x := preflightHandover(t, s, f, partition)
			input, _ := x.confirm(t, s)
			x.pending.Revision = x.active.Expected.Number
			_, err := x.g.Revoke(t.Context(), s, crlRevokeGrant(t, s, x.pending))
			must(t, err)
			if _, err = x.g.Activate(t.Context(), s, input); err == nil {
				t.Fatal("lost decision during activation")
			}
			current, err := s.CurrentRevision()
			must(t, err)
			h := crlRead(t, s, x.c.req.SourceScope)
			if current != x.active.Expected || h.Policy.Owner != x.c.source.path || h.Sequence != 2 {
				t.Fatal("partial handover")
			}
		})
	}
}

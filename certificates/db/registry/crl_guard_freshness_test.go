// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"context"
	"strconv"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
)

func TestCRLGuardFreshness(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		site := initFixture(t, engine)
		s := site.open(t)
		e := guardIssuer(t, s, site)
		ref := crlRegister(t, s, e, crlFirstURL)
		revoke, _ := crlIssue(t, s, e, ref, 42)
		g := guardOpen(t, s)
		first, tbs := crlPublishGrant(t, s, e, ref)
		der := crlGuardSign(t, g, s, e, first, tbs)
		must(t, g.ConfirmCRL(t.Context(), s, first, map[string][]byte{crlFirstURL: der}))

		// The ledger gates both new reservations and already-reserved
		// commitments at the exact NextUpdate boundary.
		req, leafTBS := plan(t, e, 43, "future")
		req.Publication = ref
		id, err := s.Reserve(req)
		must(t, err)
		before := describeGuard(t, g, s, id, guardBinding(s))
		next, _ := plan(t, e, 44, "second")
		next.Publication = ref
		s.now = func() time.Time { return clock().Add(10 * time.Minute) }
		if _, err = s.Reserve(next); err != ErrConflict {
			t.Fatal("expired list at reservation", err)
		}
		if err = g.Revalidate(before); err != ErrConflict {
			t.Fatal("expired list at commitment", err)
		}
		s.now = clock

		// While the exact publisher remains live on another handle, the
		// existing fresh list suffices for issuance. Cancellation immediately
		// withdraws that proof, even before the provider returns.
		a, body := crlPublishGrant(t, s, e, ref)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var issued Result
		_, err = g.SignCRL(ctx, s, a, func() ([]byte, error) {
			var err error
			issued, err = g.Commit(t.Context(), before, func() ([]byte, error) { return guardSign(e, leafTBS) })
			must(t, err)
			pending, err := s.Reserve(next)
			must(t, err)
			inFlight := describeGuard(t, g, s, pending, guardBinding(s))
			cancel()
			if err = g.Revalidate(inFlight); err != ErrConflict {
				t.Fatal("canceled publisher admitted", err)
			}
			return guardSign(e, body)
		})
		if err != ErrUncertain {
			t.Fatal("uncertain provider", err)
		}
		check := func(serial uint64) {
			t.Helper()
			// After return, cleanup leaves the former number consumed. The
			// still-fresh published list permits a different issuance.
			other, _ := plan(t, e, serial, "independent-"+strconv.FormatUint(serial, 10))
			other.Publication = ref
			_, err := s.Reserve(other)
			must(t, err)
			if _, err := g.SignCRL(t.Context(), s, a, func() ([]byte, error) {
				t.Fatal("replayed the uncertain publication")
				return nil, nil
			}); err != ErrConflict {
				t.Fatal("uncertain publication number reused", err)
			}
			out, err := g.Deliver(t.Context(), s, issued.ID, req.Principal)
			must(t, err)
			if out.Fingerprint != issued.Fingerprint {
				t.Fatal("receipt mismatch")
			}
		}
		check(45)
		must(t, s.Close())
		s = site.open(t)
		g = guardOpen(t, s)
		check(46)
		_, err = g.Revoke(t.Context(), s, crlRevokeGrant(t, s, revoke))
		must(t, err)
	})
}

func TestCRLGuardRevision(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		site := initFixture(t, engine)
		s := site.open(t)
		e := guardIssuer(t, s, site)
		ref := crlRegister(t, s, e, crlFirstURL)
		revoke, r := crlIssue(t, s, e, ref, 47)
		p := revisionInput(site, e.path)
		p.Spec.Issuers[0].State = decision.RevocationOnly
		p.Spec.Issuers[0].CRLScope = ref
		p.Spec.Bindings = nil
		head := revisionHistory(t, s, p)
		g := guardOpen(t, s)
		grant := crlRevokeGrant(t, s, revoke)
		if grant.Facts.State != decision.RevocationOnly {
			t.Fatal("lost restricted generation")
		}
		if _, err := g.Revoke(t.Context(), s, grant); err != ErrConflict {
			t.Fatal("accepted stale decision", err)
		}
		grant.Request.Revision = head.Number
		grant.Request.Reason = 1
		_, err := g.Revoke(t.Context(), s, grant)
		must(t, err)
		block, err := s.Compromise(CompromiseRef{Source: RevocationCompromise, ID: revoke.Issuance})
		must(t, err)
		status, err := s.KeyStatus(incidentKey(t, r.SPKI))
		must(t, err)
		if block.Declaration.Revision != head.Number || status.Revision != head.Number || !status.Blocked {
			t.Fatal("wrong active revision")
		}
		a, tbs := crlPublishGrant(t, s, e, ref)
		a.Facts.State = decision.RevocationOnly
		if _, err = g.SignCRL(t.Context(), s, a, func() ([]byte, error) { t.Fatal("stale revision signed"); return nil, nil }); err == nil {
			t.Fatal("initial revision remained active")
		}
		a.Reservation.Revision = head.Number
		der := crlGuardSign(t, g, s, e, a, tbs)
		must(t, g.ConfirmCRL(t.Context(), s, a, map[string][]byte{crlFirstURL: der}))
		must(t, s.CheckPublicationEvidence(ref))
	})
}

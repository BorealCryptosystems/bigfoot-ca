// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509/pkix"
	"encoding/asn1"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
)

// Use real ECDSA operations on both sides of a deterministic scheduling
// barrier. The signer goroutine must never call testing.T.Fatal.
func guardSign(e issuer, tbs []byte) ([]byte, error) {
	h := sha256.Sum256(tbs)
	sig, err := ecdsa.SignASN1(rand.Reader, e.key, h[:])
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(struct {
		TBS       asn1.RawValue
		Algorithm pkix.AlgorithmIdentifier
		Signature asn1.BitString
	}{
		TBS:       asn1.RawValue{FullBytes: tbs},
		Algorithm: algorithm(),
		Signature: asn1.BitString{Bytes: sig, BitLength: 8 * len(sig)},
	})
}

type guardOutcome struct {
	result Result
	err    error
}

func TestGuardInFlight(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		a, b := initFixture(t, engine), initFixture(t, engine)
		s, other := a.open(t), b.open(t)
		first, second := guardIssuer(t, s, a), guardIssuer(t, other, b)
		scope := crlRegister(t, s, first, "https://pki.example/first.crl")
		revoke, _ := crlIssue(t, s, first, scope, 12)
		shared, _, _ := incidentPairs(t)
		r, tbs := planWithKey(t, first, 13, "in-flight", shared.RawDER())
		r.Publication = scope
		id, err := s.Reserve(r)
		must(t, err)
		linked, _ := planWithKey(t, second, 14, "shared", shared.RawDER())
		linkID, err := other.Reserve(linked)
		must(t, err)
		independent, independentTBS := plan(t, second, 15, "disjoint")
		independentID, err := other.Reserve(independent)
		must(t, err)
		ctx, cancel := context.WithTimeout(t.Context(), 300*time.Second)
		defer cancel()
		g, err := NewGuard([]*Store{s, other}, 300*time.Second, 16)
		must(t, err)
		binding := Binding{
			Class:        SoftwareEffect,
			Provider:     digest("first-real-handle"),
			Participants: []uuid.UUID{s.config.Site.Domain, other.config.Site.Domain},
		}
		flight := describeGuard(t, g, s, id, binding)
		binding.Provider = digest("second-real-handle")
		stale := describeGuard(t, g, other, linkID, binding)
		separate := describeGuard(t, g, other, independentID, binding)
		entered := make(chan struct{})
		release := make(chan struct{})
		unblock := sync.OnceFunc(func() { close(release) })
		ready := make(chan guardOutcome, 1)
		var calls atomic.Int32
		go func() {
			res, err := g.Commit(ctx, flight, func() ([]byte, error) {
				if calls.Add(1) != 1 {
					return nil, ErrConflict
				}
				close(entered)
				select {
				case <-release:
					return guardSign(first, tbs)
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			})
			ready <- guardOutcome{res, err}
		}()
		finished := false
		defer func() {
			unblock()
			if !finished {
				<-ready
			}
		}()
		select {
		case <-entered:
		case got := <-ready:
			finished = true
			t.Fatal("signer never entered", got.err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		// No transaction, rank-two read lock or global provider lock can
		// be held by the callback while these independent writes commit.
		_, err = g.Revoke(ctx, s, crlRevokeGrant(t, s, revoke))
		must(t, err)
		_, err = s.Revocation(revoke.Issuance)
		must(t, err)
		_, err = g.Commit(ctx, separate, func() ([]byte, error) {
			return guardSign(second, independentTBS)
		})
		must(t, err)
		delivered, err := g.Deliver(ctx, other, independentID, independent.Principal)
		must(t, err)
		if len(delivered.Leaf) == 0 || delivered.ID != independentID {
			t.Fatal("disjoint delivery lost")
		}
		must(t, blockTestSubject(other, shared.RawDER(), incidentDecision(other, shared)))
		incidentStatus(t, other, shared, true)
		invoked := false
		_, err = g.Commit(ctx, stale, func() ([]byte, error) {
			invoked = true
			return nil, ErrInvalid
		})
		if err == nil || invoked {
			t.Fatal("commit admitted after compromise", err)
		}
		unblock()
		got := <-ready
		finished = true
		must(t, got.err)
		if calls.Load() != 1 || got.result.ID != id || len(got.result.Leaf) != 0 {
			t.Fatal("wrong in-flight disposition")
		}
		historical, err := s.Receipt(id)
		must(t, err)
		if historical.Fingerprint != got.result.Fingerprint || len(historical.Leaf) == 0 {
			t.Fatal("missing historical result")
		}
		if result, err := g.Deliver(ctx, s, id, r.Principal); err != ErrConflict || len(result.Leaf) != 0 {
			t.Fatal("late delivery not refused", err)
		}
		observed, err := g.Observe(s, id)
		must(t, err)
		if observed.State != EffectIssued || observed.Delivery != DeliverySuspended ||
			observed.IncidentDomain != other.config.Site.Domain || observed.Incident.Source != RevocationCompromise {
			t.Fatal("lost distinction between effect and delivery")
		}
	})
}

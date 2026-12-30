// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/smallstep/nosql/testutil"
)

func TestSharedLateResultSQL(t *testing.T) {
	for _, target := range testutil.SQLBackends(t) {
		t.Run(target.Name, func(t *testing.T) {
			f, a := sharedFixture(t, target)
			e := guardIssuer(t, a, f)
			id := uuid.New()
			ga, err := NewSharedGuard([]*Store{a}, time.Second, 8, id)
			must(t, err)
			r, tbs := plan(t, e, 7101, "late-result")
			request, err := a.Reserve(r)
			must(t, err)
			footprint := describeGuard(t, ga, a, request, guardBinding(a))
			b := sharedPeer(t, target, f.c)
			var gb *Guard
			var signed []byte
			calls := 0
			_, err = ga.Commit(t.Context(), footprint, func() ([]byte, error) {
				calls++
				// Replace the incarnation while the genuine signer is engaged.
				gb, err = NewSharedGuard([]*Store{b}, time.Second, 8, id)
				if err != nil {
					return nil, err
				}
				signed, err = guardSign(e, tbs)
				return signed, err
			})
			if !errors.Is(err, ErrUncertain) || calls != 1 {
				t.Fatal("late effect not uncertain", err, calls)
			}
			observed, err := gb.Observe(b, request)
			must(t, err)
			if observed.State != EffectUncertain {
				t.Fatal("late evidence changed effect", observed.State)
			}
			if _, err := gb.Deliver(t.Context(), b, request, r.Principal); err == nil {
				t.Fatal("late result delivered")
			}
			must(t, b.run(false, func(tx transaction) error {
				der, err := tx.get(b.config.index("effect-late-result", request[:]))
				if err != nil {
					return err
				}
				if !bytes.Equal(der, signed) {
					return ErrConflict
				}
				return requireAbsent(tx, b.config.index("receipt", request[:]))
			}))
			must(t, footprint.retainLateResult(signed))
			altered := bytes.Clone(signed)
			altered[len(altered)-1] ^= 1
			if err := footprint.retainLateResult(altered); err == nil {
				t.Fatal("invalid artifact retained")
			}
			if _, err := ga.Commit(t.Context(), footprint, func() ([]byte, error) { calls++; return signed, nil }); err == nil || calls != 1 {
				t.Fatal("old effect replayed")
			}
			// Replacement remains useful for unrelated authorized operations.
			next, nextTBS := plan(t, e, 7102, "replacement")
			nextID, err := b.Reserve(next)
			must(t, err)
			nextFootprint := describeGuard(t, gb, b, nextID, guardBinding(b))
			_, err = gb.Commit(t.Context(), nextFootprint, func() ([]byte, error) { return guardSign(e, nextTBS) })
			must(t, err)
		})
	}
}

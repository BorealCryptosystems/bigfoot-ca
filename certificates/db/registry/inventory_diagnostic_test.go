// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"errors"
	"reflect"
	"testing"
	"time"
)

func TestInventoryLimitDiagnostics(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		f, s, _, _, _ := inventoryReportFixture(t, engine)
		inv, err := s.Inventory(t.Context(), inventoryLimits())
		must(t, err)
		if inv.ReadCost.Rows < 1 || inv.ReadCost.Bytes < 1 {
			t.Fatal("missing measured work")
		}
		exact := InventoryLimits{MaxRows: int(inv.ReadCost.Rows), MaxBytes: inv.ReadCost.Bytes}
		got, err := s.Inventory(t.Context(), exact)
		must(t, err)
		if !reflect.DeepEqual(inv, got) {
			t.Fatal("exact work bounds changed inventory")
		}
		for _, dimension := range []string{"rows", "bytes"} {
			low := exact
			if dimension == "rows" {
				low.MaxRows--
			} else {
				low.MaxBytes--
			}
			got, err = s.Inventory(t.Context(), low)
			var bounded *InventoryLimitError
			if !errors.Is(err, ErrInventoryLimit) || !errors.As(err, &bounded) ||
				bounded.Dimension != dimension || bounded.Consumed < 0 || bounded.Next < 1 ||
				bounded.Consumed+bounded.Next <= bounded.Limit || !reflect.DeepEqual(got, PublicInventory{}) {
				t.Fatal("incomplete numeric limit diagnostic", err)
			}
		}
		must(t, s.Close())
		before := snapshot(t, f.dir)
		_, err = InspectInventory(t.Context(), f.dir, f.c, InventoryLimits{MaxRows: 1, MaxBytes: 1})
		if !errors.Is(err, ErrInventoryLimit) || before != snapshot(t, f.dir) {
			t.Fatal("offline limit mutated input", err)
		}
	})
}

func TestInventoryObservationDiagnostics(t *testing.T) {
	_, s, obs, key, _ := inventoryReportFixture(t, Bolt)
	obs.Clients[1].Observations[1].ObservedAt = clock().Add(time.Second).Format(time.RFC3339)
	_, err := s.InventoryReport(t.Context(), obs, []Digest{key}, clock(), inventoryLimits())
	var diagnostic *InventoryObservationError
	if !errors.As(err, &diagnostic) || diagnostic.Code != "time-after-report" ||
		diagnostic.Client != 2 || diagnostic.Observation != 2 || !errors.Is(err, ErrInvalid) {
		t.Fatal("lost observation position", err)
	}
	obs.Clients[1].Observations[1].ObservedAt = clock().Format(time.RFC3339)
	obs.Clients[1].Observations[1].Purpose = "private-marker"
	_, err = s.InventoryReport(t.Context(), obs, []Digest{key}, clock(), inventoryLimits())
	if !errors.As(err, &diagnostic) || diagnostic.Code != "invalid-observation" ||
		diagnostic.Client != 2 || diagnostic.Observation != 2 {
		t.Fatal("lost invalid-input position", err)
	}
}

func TestInventoryObservationTimeAndAnchor(t *testing.T) {
	_, s, obs, key, _ := inventoryReportFixture(t, Bolt)
	inv, err := s.Inventory(t.Context(), inventoryLimits())
	must(t, err)
	got, err := assessInventory(t.Context(), inv, obs, []Digest{key}, clock())
	must(t, err)
	if !got.Clients[1].Observations[0].AnchorAvailable || !got.Clients[1].Observations[0].ChainWithinValidityAtObservation {
		t.Fatal("lost known anchor or validity")
	}
	// Projection-level exercise: the selected historical path remains known,
	// while no anchor is currently available in the supplied public snapshot.
	inv.Anchors = nil
	obs.Clients[1].Observations[0].ObservedAt = clock().Add(-24 * time.Hour).Format(time.RFC3339)
	got, err = assessInventory(t.Context(), inv, obs, []Digest{key}, clock())
	must(t, err)
	if got.Clients[1].Observations[0].AnchorAvailable || got.Clients[1].Observations[0].ChainWithinValidityAtObservation {
		t.Fatal("invented available anchor or valid observation date")
	}
}

func TestInventoryExpiredCRLIsNotCurrent(t *testing.T) {
	f := initFixture(t, Bolt)
	s := f.open(t)
	e := primary(t, s, f)
	ref := crlRegister(t, s, e, crlFirstURL)
	crlPublish(t, s, e, ref)
	inv, err := s.Inventory(t.Context(), inventoryLimits())
	must(t, err)
	obs := InventoryObservations{Schema: 1, Authority: f.c.Site.Authority.String()}
	got, err := s.InventoryReport(t.Context(), obs, nil, inv.CRLs[0].NextUpdate, inventoryLimits())
	must(t, err)
	if len(got.CurrentCRLs) != 1 || got.CurrentCRLs[0].AtReport != InventoryTimeAfter {
		t.Fatal("expired CRL reported current")
	}
}

func TestPublicInventoryRejectsInconsistentEffectReceipt(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		for _, state := range []EffectState{EffectIssued, EffectRejected, EffectUncertain, EffectReserved} {
			t.Run(string(state), func(t *testing.T) {
				site := initFixture(t, engine)
				s := site.open(t)
				issuer := guardIssuer(t, s, site)
				g := guardOpen(t, s)
				_, original := deliveryFixture(t, g, s, issuer)
				must(t, s.run(true, func(tx transaction) error {
					if state == EffectIssued {
						// Malformed receipt is as invalid as a missing receipt.
						return tx.set(s.config.index("receipt", original.ID[:]), nil)
					}
					v, err := s.reservation(tx, original.ID)
					if err != nil {
						return err
					}
					e, err := s.effect(tx, v)
					if err != nil {
						return err
					}
					e.State, e.Fingerprint, e.Delivery, e.ResultObservedAt = state, Digest{}, "", time.Time{}
					if err := write(tx, s.config.index("effect", original.ID[:]), e); err != nil {
						return err
					}
					return write(tx, s.config.index("effect-step", original.ID[:], number(e.Version)), publicHash(e))
				}))
				got, err := s.Inventory(t.Context(), inventoryLimits())
				if !errors.Is(err, ErrStore) || !reflect.DeepEqual(got, PublicInventory{}) {
					t.Fatal("inconsistent effect and receipt accepted", err)
				}
			})
		}
	})
}

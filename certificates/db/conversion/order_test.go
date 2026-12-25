// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package conversion

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
)

func orderSnapshot(t *testing.T, src Source) *sourceSnapshot {
	t.Helper()
	snap, err := readSource(src)
	if err != nil && snap != nil {
		t.Fatalf("cannot read historical source: %v (%v)", err, snap.Unknown)
	}
	sourceMust(t, err)
	return snap
}

func chooseOrder(t *testing.T, snap *sourceSnapshot, src Source, id string, path registry.Path) OrderDecision {
	t.Helper()
	for _, record := range snap.Orders.records {
		r := record.resolution
		if r.Order == orderID(id) {
			d := r.OrderDecision
			d.Action = OrderInvalidated
			d.Seal = src.Seal
			d.Evidence = orderID("protected operator decision")
			if path != (registry.Path{}) {
				d.Path = path
				d.PolicyRevision = 4
				d.Action = OrderAssigned
			}
			return d
		}
	}
	t.Fatal("unknown historical order")
	return OrderDecision{}
}

func TestOrderARI(t *testing.T) {
	orderEngines(t, func(t *testing.T, f *orderFixture) {
		original, leaf := f.issue(t, afterOrderPublication)
		ref, err := acme.ARIIdentifier(leaf)
		sourceMust(t, err)
		next := f.replacement(t, f.account, ref, "LEAF.EXAMPLE.TEST")
		src := f.freeze(t)
		snap := orderSnapshot(t, src)
		hash := sha256.Sum256(leaf.Raw)
		order, account, prov, ok := snap.Orders.byLeaf(hash)
		if !ok || order != orderID(original.ID) || account != orderID(original.AccountID) || prov != orderID(original.ProvisionerID) {
			t.Fatal("certificate is not bound to its original identities")
		}
		issued := map[registry.Digest]registry.Path{hash: f.path}
		if pending, err := reconcileOrders(snap.Orders, src.Seal, true, nil, issued); err != ErrOrderUncertain || len(pending) != 2 {
			t.Fatal("unproved generation not suspended", err)
		}
		for _, path := range []registry.Path{f.path, {}} {
			d := chooseOrder(t, snap, src, next.ID, path)
			out, err := reconcileOrders(snap.Orders, src.Seal, true, []OrderDecision{d}, issued)
			sourceMust(t, err)
			if len(out) != 2 {
				t.Fatal("incomplete reconciliation")
			}
			for _, item := range out {
				switch item.Order {
				case order:
					if item.Action != OrderIssued || item.Leaf != hash || item.Path != f.path {
						t.Fatal("lost historical issuance")
					}
				case d.Order:
					if item.Action != d.Action || item.Predecessor != hash || item.Replaces != ref || item.Release != (d.Action == OrderInvalidated) {
						t.Fatal("replacement attribution changed")
					}
				default:
					t.Fatal("unrecognized order")
				}
			}
			dir := sourcePrivate(t)
			digest, err := stageOrders(t.Context(), dir, src.Engine, snap, out)
			sourceMust(t, err)
			sourceMust(t, verifyOrders(t.Context(), dir, src.Engine, digest, src.Limits))
			view, err := OpenLegacyOrders(t.Context(), dir, src.Engine, digest, src.Limits)
			sourceMust(t, err)
			current, err := view.Account(f.account.ID)
			sourceMust(t, err)
			currentKey, err := acme.KeyToID(current.Key)
			sourceMust(t, err)
			expectedKey, err := acme.KeyToID(f.account.Key)
			sourceMust(t, err)
			if currentKey != expectedKey || current.ProvisionerID != f.account.ProvisionerID {
				t.Fatal("lost public account key or provisioner")
			}
			historical, err := view.Order(t.Context(), original.ID)
			sourceMust(t, err)
			if historical.Status != acme.StatusValid || historical.CertificateID != original.CertificateID {
				t.Fatal("publication missing from reopened archive")
			}
			restored, err := view.Order(t.Context(), next.ID)
			sourceMust(t, err)
			if restored.Replaces != ref || restored.OwnsReplacement != (d.Action == OrderAssigned) || restored.Core != d.Core {
				t.Fatal("reopened assignment changed")
			}
			rows, err := sourceReadRows(filepath.Join(dir, "acme-v4"), src.Engine, src.Limits)
			sourceMust(t, err)
			if rows["acme_order_schema_v3"] != nil || rows[legacyRoles] != nil || rows[orderCores] != nil {
				t.Fatal("old writer sees V3 store")
			}
			var state struct{ Status acme.Status }
			sourceMust(t, json.Unmarshal(rows[orderNamespace+orderStates][next.ID], &state))
			holder := string(rows[orderNamespace+orderHolders][ref])
			if d.Action == OrderAssigned && (state.Status != acme.StatusPending || holder != next.ID) ||
				d.Action == OrderInvalidated && (state.Status != acme.StatusInvalid || holder != "") {
				t.Fatal("target order and conditional ownership disagree")
			}
			if !bytes.Equal(rows[orderNamespace+orderAccounts][next.AccountID], snap.Rows[orderAccounts][next.AccountID]) || !src.unchanged() {
				t.Fatal("account changed or source modified")
			}
			if err := verifyOrders(t.Context(), dir, src.Engine, orderID("not the target"), src.Limits); !errors.Is(err, ErrOrderConflict) {
				t.Fatal("foreign archive fingerprint accepted", err)
			}
		}
	})
}

func TestOrderDecision(t *testing.T) {
	orderEngines(t, func(t *testing.T, f *orderFixture) {
		o := f.ready(t)
		src := f.freeze(t)
		snap := orderSnapshot(t, src)
		projection, err := InspectOrders(t.Context(), src)
		sourceMust(t, err)
		if len(projection) != 1 || projection[0].Action != OrderSuspended || projection[0].Seal != src.Seal {
			t.Fatal("inspection granted an assignment")
		}
		d := chooseOrder(t, snap, src, o.ID, f.path)
		reject := func(t *testing.T, frozen bool, decisions ...OrderDecision) {
			t.Helper()
			if out, err := reconcileOrders(snap.Orders, src.Seal, frozen, decisions, nil); err != ErrOrderConflict || out != nil {
				t.Fatal("contradictory attribution accepted", err)
			}
		}
		reject(t, false, d)
		reject(t, true, d, d)
		for _, tc := range []struct {
			name   string
			change func(*OrderDecision)
		}{
			{"order", func(d *OrderDecision) { d.Order = orderID("foreign") }},
			{"account", func(d *OrderDecision) { d.Account = orderID("foreign") }},
			{"provisioner", func(d *OrderDecision) { d.Provisioner = orderID("foreign") }},
			{"core", func(d *OrderDecision) { d.Core = orderID("foreign") }},
			{"state", func(d *OrderDecision) { d.State = orderID("foreign") }},
			{"seal", func(d *OrderDecision) { d.Seal = orderID("foreign") }},
			{"revision", func(d *OrderDecision) { d.Revision++ }},
			{"without_policy", func(d *OrderDecision) { d.PolicyRevision = 0 }},
			{"without_evidence", func(d *OrderDecision) { d.Evidence = registry.Digest{} }},
			{"without_generation", func(d *OrderDecision) { d.Path.Generation = [16]byte{} }},
			{"without_version", func(d *OrderDecision) { d.Path.Version = registry.Digest{} }},
			{"without_chain", func(d *OrderDecision) { d.Path.Chain = registry.Digest{} }},
			{"unrecognized", func(d *OrderDecision) { d.Action = "other" }},
			{"invalidate_and_rebind", func(d *OrderDecision) { d.Action = OrderInvalidated }},
		} {
			t.Run(tc.name, func(t *testing.T) {
				bad := d
				tc.change(&bad)
				reject(t, true, bad)
			})
		}
		if _, err := reconcileOrders(snap.Orders, src.Seal, true, []OrderDecision{d}, nil); err != nil {
			t.Fatal("proved assignment rejected after failures", err)
		}
		if !src.unchanged() {
			t.Fatal("source changed during inspection")
		}
	})
}

func TestOrderEffectBoundary(t *testing.T) {
	for _, tc := range []struct {
		name string
		cut  orderCut
	}{
		{"reserved", afterOrderReservation},
		{"engaged", afterOrderStart},
		{"signed", afterOrderSignature},
		{"result", afterOrderResult},
		{"receipt", afterOrderReceipt},
	} {
		t.Run(tc.name, func(t *testing.T) {
			orderEngines(t, func(t *testing.T, f *orderFixture) {
				o, _ := f.issue(t, tc.cut)
				src := f.freeze(t)
				snap := orderSnapshot(t, src)
				d := chooseOrder(t, snap, src, o.ID, registry.Path{})
				assign := chooseOrder(t, snap, src, o.ID, f.path)
				out, err := reconcileOrders(snap.Orders, src.Seal, true, []OrderDecision{d}, nil)
				_, assignErr := reconcileOrders(snap.Orders, src.Seal, true, []OrderDecision{assign}, nil)
				if tc.cut == afterOrderReservation {
					sourceMust(t, err)
					if assignErr != ErrOrderConflict || len(out) != 1 || out[0].Action != OrderInvalidated {
						t.Fatal("reservation was reassigned or not conditionally invalidated", assignErr)
					}
					dir := sourcePrivate(t)
					sum, err := stageOrders(t.Context(), dir, src.Engine, snap, out)
					sourceMust(t, err)
					view, err := OpenLegacyOrders(t.Context(), dir, src.Engine, sum, src.Limits)
					sourceMust(t, err)
					stored, err := view.Order(t.Context(), o.ID)
					sourceMust(t, err)
					if stored.Status != acme.StatusInvalid || stored.Revision != d.Revision+1 {
						t.Fatal("aborted claim was not durably invalidated")
					}
				} else if err != ErrOrderUncertain || assignErr != ErrOrderUncertain || len(out) != 1 ||
					out[0].Action != OrderSuspended || out[0].Release || out[0].Path != (registry.Path{}) {
					t.Fatal("possible effect lost or reassigned", err, assignErr)
				}
				if !src.unchanged() {
					t.Fatal("inspection altered a signing claim")
				}
			})
		})
	}
}

func TestOrderForeignARI(t *testing.T) {
	for _, tc := range []string{"account", "provisioner", "identifier", "noncanonical", "holder"} {
		t.Run(tc, func(t *testing.T) {
			f := newOrderFixture(t, registry.Bolt)
			_, leaf := f.issue(t, afterOrderPublication)
			ref, err := acme.ARIIdentifier(leaf)
			sourceMust(t, err)
			acc := f.account
			host := "leaf.example.test"
			switch tc {
			case "account":
				acc = f.newAccount(t, acc.ProvisionerID)
			case "provisioner":
				acc = f.newAccount(t, "other")
			case "identifier":
				host = "foreign.example.test"
			case "noncanonical":
				ref += "="
			}
			next := f.replacement(t, acc, ref, host)
			if tc == "holder" {
				sourceMust(t, f.store.Set([]byte(orderHolders), []byte(ref), []byte(next.ID+"other")))
			}
			src := f.freeze(t)
			if _, err := readSource(src); err == nil || !src.unchanged() {
				t.Fatal("foreign replacement accepted or original changed")
			}
		})
	}
}

func TestOrderAccountOnly(t *testing.T) {
	orderEngines(t, func(t *testing.T, f *orderFixture) {
		sourceMust(t, f.store.Set([]byte("nonces"), []byte("old-nonce"), []byte("used")))
		src := f.freeze(t)
		snap := orderSnapshot(t, src)
		dir := sourcePrivate(t)
		sum, err := stageOrders(t.Context(), dir, src.Engine, snap, nil)
		sourceMust(t, err)
		view, err := OpenLegacyOrders(t.Context(), dir, src.Engine, sum, src.Limits)
		sourceMust(t, err)
		account, err := view.Account(f.account.ID)
		sourceMust(t, err)
		if account.ProvisionerID != f.account.ProvisionerID || !account.Key.IsPublic() {
			t.Fatal("lost idle account")
		}
		if _, err = view.Account("foreign"); err != registry.ErrMissing {
			t.Fatal("invented account", err)
		}
		rows, err := verifiedOrderRows(t.Context(), dir, src.Engine, sum, src.Limits)
		sourceMust(t, err)
		if len(rows["nonces"]) != 0 || !src.unchanged() {
			t.Fatal("nonce copied or original changed")
		}
	})
}

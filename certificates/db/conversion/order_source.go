// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package conversion

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"sort"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmedb "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/smallstep/nosql"
)

const (
	orderCores        = "acme_order_core_v3"
	orderStates       = "acme_order_state_v3"
	orderHolders      = "acme_order_replacements"
	orderAccounts     = "acme_accounts"
	orderCertificates = "acme_certs"
	orderSerials      = "acme_serial_certs_index"
	classicIntent     = "acme_classic_finalization"
	classicStart      = "classic_finalization_started_v1"
	classicResult     = "acme_classic_finalization_result"
	slhIntent         = "acme_slh_finalization"
	slhResult         = "acme_slh_finalization_result"
	popTrace          = "acme_pop_trace"
	popDER            = "acme_pop_trace_der"
)

type observedOrder struct {
	order *acme.Order
	names map[acme.Identifier]bool
	leaf  *acme.Certificate
	index int
}

func orderID(id string) registry.Digest { return sha256.Sum256([]byte(id)) }

// readOrders runs while the bounded snapshot is still protected by the
// native store lock. The ACME adapter opens existing tables only. Its V3
// decoder authenticates the core/state linkage, compact index, reserved
// proof storage and optional details without updating expiration or state.
func readOrders(ctx context.Context, db nosql.DB, rows sourceRows) (orderInventory, error) {
	var empty orderInventory
	if err := ctx.Err(); err != nil {
		return empty, err
	}
	var populated bool
	for _, table := range acmedb.TableNames() {
		if len(rows[string(table)]) != 0 {
			populated = true
			break
		}
	}
	if !populated {
		return empty, nil
	}
	store := &authoritydb.DB{DB: db}
	if acmedb.CheckOrderV3Marker(store) != nil || string(rows["acme_order_schema_v3"]["complete"]) != "v3" {
		return empty, ErrOrderConflict
	}
	adapter, err := acmedb.NewForOfflineV3IndexAudit(ctx, store, "", nil)
	if err != nil || adapter.AuditOrderV3CompactIndex(ctx, false) != nil {
		return empty, ErrOrderConflict
	}
	if len(rows[orderCores]) != len(rows[orderStates]) ||
		len(rows[orderCores]) != len(rows["acme_account_order_page_v3"]) ||
		len(rows[orderCertificates]) != len(rows[orderSerials]) {
		return empty, ErrOrderConflict
	}
	if len(rows[orderAccounts]) != len(rows["acme_keyID_accountID_index"]) {
		return empty, ErrOrderConflict
	}
	for id, raw := range rows[orderAccounts] {
		if err := ctx.Err(); err != nil {
			return empty, err
		}
		acc, err := decodeOrderAccount(id, raw)
		if err != nil {
			return empty, ErrOrderConflict
		}
		kid, err := acme.KeyToID(acc.Key)
		if err != nil || string(rows["acme_keyID_accountID_index"][kid]) != id {
			return empty, ErrOrderConflict
		}
	}
	keys := make([]string, 0, len(rows[orderCores]))
	for id := range rows[orderCores] {
		keys = append(keys, id)
	}
	sort.Strings(keys)
	inv := orderInventory{leaves: make(map[registry.Digest]int)}
	seen := make(map[string]observedOrder, len(keys))
	hashes := make(map[registry.Digest]bool, len(keys))
	for _, id := range keys {
		if err := ctx.Err(); err != nil {
			return empty, err
		}
		o, err := adapter.GetOrder(ctx, id)
		// This reader is solely for the frozen pre-registry format.
		// Never discard an existing assignment and infer another one.
		if err != nil || o.ID != id || o.Assignment != nil || hashes[orderID(id)] {
			return empty, ErrOrderConflict
		}
		hashes[orderID(id)] = true
		if (o.Status == acme.StatusPending || o.Status == acme.StatusReady || o.Status == acme.StatusProcessing) && checkOrderAuthorizations(o, rows) != nil {
			return empty, ErrOrderConflict
		}
		names, err := orderNames(o)
		if err != nil {
			return empty, err
		}
		account, err := adapter.GetAccount(ctx, o.AccountID)
		if err != nil || account.ID != o.AccountID || account.ProvisionerID == "" ||
			account.ProvisionerID != o.ProvisionerID || account.Key == nil ||
			!account.Key.Valid() || !account.Key.IsPublic() ||
			(account.Status != acme.StatusValid && account.Status != acme.StatusDeactivated && account.Status != acme.StatusRevoked) {
			return empty, ErrOrderConflict
		}
		kid, err := acme.KeyToID(account.Key)
		if err != nil || string(rows["acme_keyID_accountID_index"][kid]) != o.AccountID {
			return empty, ErrOrderConflict
		}
		core, state := rows[orderCores][id], rows[orderStates][id]
		var version struct {
			Revision uint64
			CoreHash registry.Digest
		}
		if json.Unmarshal(state, &version) != nil || version.CoreHash != sha256.Sum256(core) || version.Revision == 0 {
			return empty, ErrOrderConflict
		}
		r := OrderResolution{
			OrderDecision: OrderDecision{
				Order: orderID(id), Account: orderID(o.AccountID), Provisioner: orderID(o.ProvisionerID),
				Core: version.CoreHash, State: sha256.Sum256(state), Revision: version.Revision,
			},
			AccountRecord: sha256.Sum256(rows[orderAccounts][o.AccountID]),
			Replaces:      o.Replaces,
		}
		entry := observedOrder{order: o, names: names, index: len(inv.records)}
		var issuer registry.Digest
		if o.Status == acme.StatusValid && o.MTC == nil {
			cert, err := adapter.GetCertificate(ctx, o.CertificateID)
			if err != nil || cert.OrderID != id || cert.AccountID != account.ID || cert.Leaf == nil ||
				cert.Leaf.SerialNumber == nil || !issuedNamesMatch(cert.Leaf, names) ||
				o.PoP != nil && !bytes.Equal(o.PoP.SubjectSPKI, cert.Leaf.RawSubjectPublicKeyInfo) {
				return empty, ErrOrderConflict
			}
			indexed, err := adapter.GetCertificateBySerial(ctx, cert.Leaf.SerialNumber.String())
			if err != nil || indexed.ID != cert.ID || !bytes.Equal(indexed.Leaf.Raw, cert.Leaf.Raw) {
				return empty, ErrOrderConflict
			}
			r.Leaf = sha256.Sum256(cert.Leaf.Raw)
			if _, exists := inv.leaves[r.Leaf]; exists {
				return empty, ErrOrderConflict
			}
			inv.leaves[r.Leaf] = entry.index
			entry.leaf = cert
			if len(cert.Intermediates) != 0 {
				issuer = sha256.Sum256(cert.Intermediates[0].Raw)
			}
		}
		effect, err := inspectOrderEffect(ctx, adapter, rows, entry)
		if err != nil {
			return empty, err
		}
		inv.records = append(inv.records, orderRecord{
			resolution: r, status: o.Status, accountActive: account.Status == acme.StatusValid,
			effect: effect, issuer: issuer,
		})
		seen[id] = entry
	}
	if len(inv.leaves) != len(rows[orderCertificates]) {
		return empty, ErrOrderUncertain
	}
	// No signing evidence may disappear because the corresponding public
	// order is missing. An orphan requires independent investigation.
	for _, table := range []string{classicIntent, classicStart, classicResult, slhIntent, slhResult,
		"acme_slh_processing_result_v1", popTrace, popDER} {
		for id := range rows[table] {
			if table == popDER && (strings.HasPrefix(id, "serial/") || strings.HasPrefix(id, "resolved/")) {
				continue
			}
			if _, ok := seen[id]; !ok {
				return empty, ErrOrderUncertain
			}
		}
	}
	if err := inv.checkOrderEvidence(rows, seen); err != nil {
		return empty, err
	}
	if err := inv.linkReplacements(seen, rows[orderHolders]); err != nil {
		return empty, err
	}
	return inv, nil
}

// V3 allowed a nonempty intersection. This verifies the historical fact
// only. Future issuance must separately apply the effective current policy.
func (inv orderInventory) linkReplacements(seen map[string]observedOrder, holders map[string][]byte) error {
	byARI := make(map[string]observedOrder, len(inv.leaves))
	for _, e := range seen {
		if e.leaf == nil {
			continue
		}
		ari, err := acme.ARIIdentifier(e.leaf.Leaf)
		if err != nil {
			continue // A leaf without AKI cannot be a predecessor.
		}
		if _, exists := byARI[ari]; exists {
			return ErrOrderConflict
		}
		byARI[ari] = e
	}
	for ref, id := range holders {
		e, ok := seen[string(id)]
		if !ok || ref == "" || e.order.Replaces != ref {
			return ErrOrderConflict
		}
	}
	for id, e := range seen {
		ref := e.order.Replaces
		if ref == "" {
			continue
		}
		prior, ok := byARI[ref]
		if _, _, err := acme.ParseARIIdentifier(ref); err != nil || !ok || prior.order.ID == id ||
			prior.order.AccountID != e.order.AccountID || prior.order.ProvisionerID != e.order.ProvisionerID {
			return ErrOrderConflict
		}
		var shared bool
		for name := range e.names {
			if prior.names[name] {
				shared = true
				break
			}
		}
		holder := string(holders[ref])
		if !shared || holder != id && e.order.Status != acme.StatusInvalid {
			return ErrOrderConflict
		}
		r := &inv.records[e.index]
		r.resolution.Predecessor = inv.records[prior.index].resolution.Leaf
		r.ownsReplacement = holder == id
	}
	return nil
}

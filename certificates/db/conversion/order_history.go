// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package conversion

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
)

const (
	classicBindings  = "acme_classic_finalization_serial"
	slhBindings      = "acme_slh_finalization_serial"
	classicReceipts  = "classic_sql_ca_certificates_v1"
	externalReceipts = "classic_external_ca_certificates_v1"
)

// Start from the reverse indexes as well as the visible orders. In
// particular, absence of a signing claim is not exculpatory if a different
// table still records an effect for the same order or reserved serial.
func (inv orderInventory) checkOrderEvidence(rows sourceRows, seen map[string]observedOrder) error {
	for serial, raw := range rows[slhBindings] {
		id := string(raw)
		var intent struct{ Serial string }
		if json.Unmarshal(rows[slhIntent][id], &intent) != nil || intent.Serial != serial {
			return ErrOrderConflict
		}
	}
	for key, raw := range rows[classicBindings] {
		if op, ok := strings.CutPrefix(key, "operation:"); ok {
			var intent struct{ OperationID string }
			if op == "" || json.Unmarshal(rows[classicIntent][string(raw)], &intent) != nil || intent.OperationID != op {
				return ErrOrderConflict
			}
			continue
		}
		var b struct {
			OrderID           string
			Serial            string
			Version           int
			IssuerFingerprint registry.Digest
		}
		if json.Unmarshal(raw, &b) != nil || key != b.Serial || rows[classicIntent][b.OrderID] == nil {
			return ErrOrderConflict
		}
		var intent struct {
			Serial            string
			Version           int
			IssuerFingerprint registry.Digest
		}
		if json.Unmarshal(rows[classicIntent][b.OrderID], &intent) != nil || intent.Version != b.Version {
			return ErrOrderConflict
		}
		if b.Version == 1 && (intent.Serial != key || intent.IssuerFingerprint != b.IssuerFingerprint) {
			return ErrOrderConflict
		}
		if b.Version == 3 {
			var result struct {
				Serial            string
				IssuerFingerprint registry.Digest
			}
			if json.Unmarshal(rows[classicResult][b.OrderID], &result) != nil || result.Serial != key || result.IssuerFingerprint != b.IssuerFingerprint {
				return ErrOrderConflict
			}
		}
	}
	for id, raw := range rows[classicIntent] {
		var intent struct {
			Version     int
			Serial      string
			OperationID string
		}
		if json.Unmarshal(raw, &intent) != nil {
			return ErrOrderConflict
		}
		switch intent.Version {
		case 1:
			if rows[classicBindings][intent.Serial] == nil {
				return ErrOrderConflict
			}
		case 3:
			if string(rows[classicBindings]["operation:"+intent.OperationID]) != id {
				return ErrOrderConflict
			}
		default:
			return ErrOrderConflict
		}
	}
	for id, raw := range rows[slhIntent] {
		var intent struct{ Serial string }
		if json.Unmarshal(raw, &intent) != nil || string(rows[slhBindings][intent.Serial]) != id {
			return ErrOrderConflict
		}
	}
	// Authority receipts are on the source only. The imported registry
	// stores their public leaf and chain while the ACME archive retains
	// the finalization records, certificate and replacement ownership.
	for _, table := range []string{classicReceipts, externalReceipts} {
		for serial, raw := range rows[table] {
			var receipt struct {
				OrderID       string
				AccountID     string
				ProvisionerID string
				IntentDigest  registry.Digest
				ChainDER      [][]byte
			}
			if json.Unmarshal(raw, &receipt) != nil || len(receipt.ChainDER) < 2 {
				return ErrOrderConflict
			}
			e, ok := seen[receipt.OrderID]
			if !ok || e.order.AccountID != receipt.AccountID || e.order.ProvisionerID != receipt.ProvisionerID ||
				rows[classicIntent][receipt.OrderID] == nil || receipt.IntentDigest != sha256.Sum256(rows[classicIntent][receipt.OrderID]) ||
				!bytes.Equal(receipt.ChainDER[0], rows["x509_certs"][serial]) {
				return ErrOrderConflict
			}
			if e.leaf == nil {
				inv.records[e.index].effect = possibleOrderEffect
			} else if !exactOrderChain(e.leaf, receipt.ChainDER) {
				return ErrOrderConflict
			}
		}
	}
	for id, e := range seen {
		if e.leaf == nil {
			continue
		}
		serial := e.leaf.Leaf.SerialNumber.String()
		if e.order.PoP != nil {
			if len(rows[popDER]["serial/"+serial]) != sha256.Size {
				return ErrOrderConflict
			}
			continue
		}
		if rows[slhResult][id] != nil {
			continue
		}
		var intent struct{ Version int }
		if json.Unmarshal(rows[classicIntent][id], &intent) != nil || rows[classicBindings][serial] == nil {
			return ErrOrderConflict
		}
		var start struct {
			OrderID            string
			IntentDigest       registry.Digest
			ApprovedDigest     registry.Digest
			ProfileValidated   bool
			ResultBoundToClaim bool
			ResultDigest       string
		}
		if json.Unmarshal(rows[classicStart][id], &start) != nil || start.OrderID != id ||
			start.IntentDigest != sha256.Sum256(rows[classicIntent][id]) {
			return ErrOrderConflict
		}
		table := classicReceipts
		if intent.Version == 3 {
			table = externalReceipts
			hash := sha256.Sum256(rows[classicResult][id])
			if !start.ResultBoundToClaim || !start.ProfileValidated || start.ApprovedDigest == (registry.Digest{}) ||
				start.ResultDigest != hex.EncodeToString(hash[:]) {
				return ErrOrderConflict
			}
		}
		if _, full := rows[table]; full && rows[table][serial] == nil {
			return ErrOrderConflict
		}
	}
	return nil
}

// An assignment remains pending when a verifier cannot establish that the
// original authorizations still belong to this account and order.
func checkOrderAuthorizations(o *acme.Order, rows sourceRows) error {
	seen := make(map[string]bool)
	for _, id := range o.AuthorizationIDs {
		var az struct {
			ID         string
			AccountID  string
			PoPOrderID string
		}
		if id == "" || seen[id] || json.Unmarshal(rows["acme_authzs"][id], &az) != nil || az.ID != id ||
			az.AccountID != o.AccountID || az.PoPOrderID != "" && az.PoPOrderID != o.ID {
			return ErrOrderConflict
		}
		seen[id] = true
	}
	return nil
}

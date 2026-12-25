// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package conversion

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
)

// InspectOrders returns non-secret references for the operator to reconcile
// on a frozen source. Unattributed orders are suspended. No assignment is
// inferred, no predecessor reservation is released and no site is created.
func InspectOrders(ctx context.Context, src Source) ([]OrderResolution, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, ErrOrderConflict
	}
	snap, err := readSource(src)
	if err != nil {
		return nil, err
	}
	out := make([]OrderResolution, 0, snap.Orders.count())
	for _, record := range snap.Orders.records {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		r := record.resolution
		r.Seal = src.Seal
		r.Action = OrderSuspended
		if record.effect == publishedOrder {
			r.Action = OrderIssued
		} else if record.status == acme.StatusInvalid && record.effect == noOrderEffect && !record.ownsReplacement {
			r.Action = OrderInvalid
		}
		out = append(out, r)
	}
	return out, nil
}

// LegacyOrders is an immutable local lookup on the authenticated conversion
// archive. It holds no signer, service credentials or live database handles.
type LegacyOrders struct {
	accounts map[string][]byte
	cores    map[string][]byte
	states   map[string][]byte
	holders  map[string][]byte
}

// OpenLegacyOrders verifies the full archive against the pinned conversion
// digest before exposing account and order lookups. Only an authorized
// offline or service owner may open this private snapshot.
func OpenLegacyOrders(ctx context.Context, dir string, engine registry.Engine, expected registry.Digest, limits SourceLimits) (*LegacyOrders, error) {
	if ctx == nil {
		return nil, ErrOrderConflict
	}
	rows, err := verifiedOrderRows(ctx, dir, engine, expected, limits)
	if err != nil {
		return nil, err
	}
	for _, table := range []string{orderAccounts, orderCores, orderStates, orderHolders} {
		if rows[table] == nil {
			return nil, ErrOrderConflict
		}
	}
	return &LegacyOrders{accounts: rows[orderAccounts], cores: rows[orderCores], states: rows[orderStates], holders: rows[orderHolders]}, nil
}

// Account returns a newly decoded public account key and its exact rollover
// generation, never an external account binding secret or a bearer token.
func (a *LegacyOrders) Account(id string) (*acme.Account, error) {
	if a == nil || id == "" || len(id) > 255 {
		return nil, ErrOrderConflict
	}
	raw, ok := a.accounts[id]
	if !ok {
		return nil, registry.ErrMissing
	}
	return decodeOrderAccount(id, raw)
}

// Preserve the V3 wire order for a canonical round trip. In particular,
// do not copy private JWK fields, duplicate properties or unknown secrets
// that a permissive decoder would ignore on an otherwise public account.
type historicalAccount struct {
	KeyGeneration   uint64           `json:"keyGeneration,omitempty"`
	ID              string           `json:"id"`
	Key             *jose.JSONWebKey `json:"key"`
	Contact         []string         `json:"contact,omitempty"`
	Status          acme.Status      `json:"status"`
	LocationPrefix  string           `json:"locationPrefix"`
	ProvisionerID   string           `json:"provisionerID,omitempty"`
	ProvisionerName string           `json:"provisionerName"`
	CreatedAt       time.Time        `json:"createdAt"`
	DeactivatedAt   time.Time        `json:"deactivatedAt"`
}

func decodeOrderAccount(id string, raw []byte) (*acme.Account, error) {
	var row historicalAccount
	if !legacyDecode(raw, &row) || row.ID != id || len(id) == 0 || len(id) > 255 || row.ProvisionerID == "" ||
		row.CreatedAt.IsZero() || row.Key == nil || !row.Key.Valid() || !row.Key.IsPublic() ||
		row.Status != acme.StatusValid && row.Status != acme.StatusDeactivated && row.Status != acme.StatusRevoked {
		return nil, ErrOrderConflict
	}
	return &acme.Account{ID: id, KeyGeneration: row.KeyGeneration, Key: row.Key, Status: row.Status,
		ProvisionerID: row.ProvisionerID, ProvisionerName: row.ProvisionerName, Contact: row.Contact, LocationPrefix: row.LocationPrefix}, nil
}

// LegacyOrder exposes historical identities, state and current ARI ownership.
// It cannot authorize issuance or replace the immutable attribution receipt.
type LegacyOrder struct {
	ID              string
	AccountID       string
	ProvisionerID   string
	Revision        uint64
	Status          acme.Status
	CertificateID   string
	Replaces        string
	OwnsReplacement bool
	Core            registry.Digest
	State           registry.Digest
}

// Order reads an exact archived V3 order without evaluating expiry and
// without acquiring, transferring or releasing its replacement reservation.
func (a *LegacyOrders) Order(ctx context.Context, id string) (LegacyOrder, error) {
	var out LegacyOrder
	if a == nil || ctx == nil || id == "" || len(id) > 255 {
		return out, ErrOrderConflict
	}
	if err := ctx.Err(); err != nil {
		return out, err
	}
	core, ok := a.cores[id]
	if !ok {
		return out, registry.ErrMissing
	}
	var state struct {
		CoreHash    registry.Digest
		Revision    uint64
		Status      acme.Status
		Certificate string
	}
	if json.Unmarshal(core, &out) != nil || out.ID != id || json.Unmarshal(a.states[id], &state) != nil ||
		state.CoreHash != sha256.Sum256(core) || state.Revision == 0 {
		return LegacyOrder{}, ErrOrderConflict
	}
	out.Revision = state.Revision
	out.Status = state.Status
	out.CertificateID = state.Certificate
	out.OwnsReplacement = out.Replaces != "" && string(a.holders[out.Replaces]) == id
	out.Core = state.CoreHash
	out.State = sha256.Sum256(a.states[id])
	return out, nil
}

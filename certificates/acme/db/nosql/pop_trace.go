// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/smallstep/nosql"
)

type popTracePhase string

const (
	popTraceReserved popTracePhase = "reserved-v2"
	popTraceSigned   popTracePhase = "signed-v2"
	popTraceStored   popTracePhase = "stored-v2"
	popTraceIncident popTracePhase = "incident-v2"
)

// popTrace is deliberately small. The exact signed chain has a separate,
// immutable record so account deactivation never rewrites certificate DER.
type popTrace struct {
	Version       int               `json:"version"`
	Phase         popTracePhase     `json:"phase"`
	OrderID       string            `json:"orderID"`
	AccountID     string            `json:"accountID"`
	ProvisionerID string            `json:"provisionerID"`
	FinalizerID   string            `json:"finalizerID"`
	Slot          int               `json:"slot"`
	Serial        string            `json:"serial,omitempty"`
	DERHash       [sha256.Size]byte `json:"derHash,omitempty"`
	UpdatedAt     time.Time         `json:"updatedAt"`
}

func (db *DB) readPoPTrace(orderID string) (*popTrace, error) {
	data, err := db.db.Get(popTraceTable, []byte(orderID))
	if err != nil {
		return nil, err
	}
	if len(data) > 2048 {
		return nil, errors.New("ACME PoP trace exceeds metadata bound")
	}
	var trace popTrace
	if err := json.Unmarshal(data, &trace); err != nil {
		return nil, err
	}
	if trace.Version != 2 || trace.OrderID != orderID ||
		trace.AccountID == "" || trace.ProvisionerID == "" ||
		trace.FinalizerID == "" || trace.Slot < 0 ||
		trace.UpdatedAt.IsZero() {
		return nil, errors.New("ACME PoP trace is corrupt")
	}
	switch trace.Phase {
	case popTraceReserved:
		if trace.Serial != "" || trace.DERHash != [sha256.Size]byte{} {
			return nil, errors.New("ACME PoP reserved trace carries signed data")
		}
	case popTraceSigned, popTraceStored:
		if trace.Serial == "" || trace.DERHash == [sha256.Size]byte{} {
			return nil, errors.New("ACME PoP signed trace lacks DER identity")
		}
	case popTraceIncident:
		if trace.Serial != "" && trace.DERHash == [sha256.Size]byte{} {
			return nil, errors.New("ACME PoP incident trace lacks DER hash")
		}
	default:
		return nil, errors.New("ACME PoP trace phase is invalid")
	}
	return &trace, nil
}

// BeginPoPFinalizer registers the sole live finalizer for an order before
// reservation. A second caller cannot take or release another caller's token.
func (db *DB) BeginPoPFinalizer(ctx context.Context, orderID string) (string, error) {
	if db == nil || ctx == nil || ctx.Err() != nil || orderID == "" {
		return "", acme.NewError(acme.ErrorMalformedType,
			"invalid PoP finalizer request")
	}
	token, err := randID()
	if err != nil {
		return "", err
	}
	db.popMu.Lock()
	defer db.popMu.Unlock()
	if !db.popReady || db.popPoisoned {
		return "", acme.NewError(acme.ErrorNotImplementedType,
			"ACME PoP reconciliation is required")
	}
	if db.popFinalizers == nil {
		db.popFinalizers = make(map[string]string)
	}
	if db.popFinalizers[orderID] != "" {
		return "", acme.NewError(acme.ErrorOrderNotReadyType,
			"PoP order already has a finalizer")
	}
	db.popFinalizers[orderID] = token
	return token, nil
}

// EndPoPFinalizer removes only the caller's own token. Persistent traces and
// slots are unaffected; reconciliation determines their fate separately.
func (db *DB) EndPoPFinalizer(orderID, token string) {
	if db == nil || orderID == "" || token == "" {
		return
	}
	db.popMu.Lock()
	if db.popFinalizers[orderID] == token {
		delete(db.popFinalizers, orderID)
	}
	db.popMu.Unlock()
}

func (db *DB) poPFinalizerOwns(orderID, token string) bool {
	return token != "" && db.popFinalizers[orderID] == token
}

// countPoPIncidents counts each order once, whether an incident retains its
// slot or has been moved out of the active slot table by deactivation.
// Callers hold popMu and supply the active order IDs from the current scan.
func (db *DB) countPoPIncidents(active map[string]bool) (int,
	map[string]int, error,
) {
	entries, err := db.db.List(popTraceTable)
	if err != nil {
		return 0, nil, err
	}
	perAccount := make(map[string]int)
	count := 0
	for _, entry := range entries {
		if entry == nil || len(entry.Key) == 0 {
			return 0, nil, errors.New("ACME PoP trace index is corrupt")
		}
		trace, err := db.readPoPTrace(string(entry.Key))
		if err != nil {
			return 0, nil, err
		}
		if trace.Phase != popTraceIncident {
			if !active[trace.OrderID] {
				return 0, nil, errors.New("ACME PoP trace has no active slot")
			}
			continue
		}
		if active[trace.OrderID] {
			continue
		}
		count++
		perAccount[trace.AccountID]++
	}
	return count, perAccount, nil
}

func (db *DB) ensurePoPTraceAbsent(orderID string) error {
	_, err := db.db.Get(popTraceTable, []byte(orderID))
	if nosql.IsErrNotFound(err) {
		return nil
	}
	if err != nil {
		return err
	}
	return errors.New("ACME PoP order already has a trace")
}

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
	"github.com/smallstep/nosql"
)

// maxPoPTraceBytes bounds the original trace plus the public attribution name.
// Its encoded name is bounded to 4 KiB; 8 KiB includes the remaining intent,
// account, profile and proof fields. Exact certificate DER is stored separately.
const maxPoPTraceBytes = 8 << 10

type popTracePhase string

const (
	popTraceReserved popTracePhase = "reserved-v3"
	popTraceEngaged  popTracePhase = "engaged-v3"
	popTraceSigned   popTracePhase = "signed-v3"
	popTraceStored   popTracePhase = "stored-v3"
	popTraceIncident popTracePhase = "incident-v3"
)

// popTrace is deliberately small. The exact signed chain has a separate,
// immutable record so account deactivation never rewrites certificate DER.
type popTrace struct {
	// ResultObservedAt is accepted only from the private registry proof. It is
	// independent of certificate validity and the later authority-store write.
	ResultObservedAt time.Time                  `json:"resultObservedAt,omitzero"`
	Request          popTraceRequest            `json:"request"`
	Decision         casapi.KEMIssuanceDecision `json:"decision"`
	Version          int                        `json:"version"`
	Phase            popTracePhase              `json:"phase"`
	OrderID          string                     `json:"orderID"`
	AccountID        string                     `json:"accountID"`
	ProvisionerID    string                     `json:"provisionerID"`
	FinalizerID      string                     `json:"finalizerID"`
	Slot             int                        `json:"slot"`
	Serial           string                     `json:"serial,omitempty"`
	DERHash          [sha256.Size]byte          `json:"derHash,omitempty"`
	// StoredAt marks a durable authority-store observation carried into an
	// incident. Transaction order, not wall-clock comparison, is causal.
	StoredAt  time.Time `json:"storedAt,omitempty"`
	Engaged   bool      `json:"engaged,omitempty"`
	UpdatedAt time.Time `json:"updatedAt"`
}

func (db *DB) readPoPTrace(orderID string) (*popTrace, error) {
	return db.readPoPTraceContext(context.Background(), orderID)
}

func (db *DB) readPoPTraceContext(ctx context.Context, orderID string) (*popTrace, error) {
	data, err := db.getBoundedContext(ctx, popTraceTable, []byte(orderID), maxPoPTraceBytes)
	if err != nil {
		return nil, err
	}
	return decodePoPTrace(orderID, data)
}

func decodePoPTrace(orderID string, data []byte) (*popTrace, error) {
	if len(data) > maxPoPTraceBytes {
		return nil, errors.New("ACME PoP trace exceeds metadata bound")
	}
	var trace popTrace
	if err := canonicalOrderJSON(data, &trace, maxPoPTraceBytes); err != nil {
		return nil, err
	}
	if !trace.Request.valid() || !trace.Decision.Valid() || trace.Serial != "" && trace.Serial != trace.Decision.Serial ||
		trace.Version != 3 || trace.OrderID != orderID ||
		trace.AccountID == "" || trace.ProvisionerID == "" ||
		trace.FinalizerID == "" || trace.Slot < 0 ||
		trace.UpdatedAt.IsZero() {
		return nil, errors.New("ACME PoP trace is corrupt")
	}
	if trace.Decision.OrderBinding == "" && !trace.ResultObservedAt.IsZero() ||
		trace.Serial == "" && !trace.ResultObservedAt.IsZero() ||
		trace.Decision.OrderBinding != "" && trace.Serial != "" && trace.ResultObservedAt.IsZero() {
		return nil, errors.New("PoP result observation is inconsistent")
	}
	switch trace.Phase {
	case popTraceReserved:
		if trace.Serial != "" || trace.DERHash != [sha256.Size]byte{} ||
			!trace.StoredAt.IsZero() || trace.Engaged {
			return nil, errors.New("ACME PoP reserved trace carries signed data")
		}
	case popTraceEngaged:
		if !trace.Engaged || trace.Serial != "" ||
			trace.DERHash != [sha256.Size]byte{} ||
			!trace.StoredAt.IsZero() {
			return nil, errors.New("ACME PoP engagement trace is corrupt")
		}
	case popTraceSigned, popTraceStored:
		if !trace.Engaged || trace.Serial == "" ||
			trace.DERHash == [sha256.Size]byte{} {
			return nil, errors.New("ACME PoP signed trace lacks DER identity")
		}
		if trace.Phase == popTraceSigned && !trace.StoredAt.IsZero() ||
			trace.Phase == popTraceStored && trace.StoredAt.IsZero() {
			return nil, errors.New("ACME PoP signed trace carries stored data")
		}
	case popTraceIncident:
		if !trace.Engaged || (trace.Serial == "") != (trace.DERHash == [sha256.Size]byte{}) ||
			trace.Serial == "" && !trace.StoredAt.IsZero() {
			return nil, errors.New("ACME PoP incident trace is inconsistent")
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
func (db *DB) countPoPIncidents(active map[string]bool, capacity int) (int,
	map[string]int, error,
) {
	perAccount := make(map[string]int)
	count := 0
	err := db.scanPoPTraces(capacity, func(trace *popTrace) error {
		if trace.Phase != popTraceIncident {
			if !active[trace.OrderID] {
				return errors.New("ACME PoP trace has no active slot")
			}
		} else if !active[trace.OrderID] {
			count++
			if count > capacity-len(active) {
				return errors.New("ACME PoP incidents exceed configured capacity")
			}
			perAccount[trace.AccountID]++
		}
		return nil
	})
	if err != nil {
		return 0, nil, err
	}
	return count, perAccount, nil
}

// scanPoPTraces validates each bounded page before handing records to a
// caller. It never falls back to a full-table List or a per-record Get.
func (db *DB) scanPoPTraces(capacity int, visit func(*popTrace) error) error {
	pager, ok := db.db.(boundedStorePager)
	if !ok || capacity <= 0 {
		return errors.New("ACME PoP trace requires bounded paging")
	}
	var after []byte
	seen := 0
	for {
		entries, err := pager.ListPage(popTraceTable, after, 32, maxPoPTraceBytes)
		if err != nil {
			return err
		}
		if len(entries) > 32 {
			return errors.New("ACME PoP trace page exceeded its limit")
		}
		if len(entries) == 0 {
			return nil
		}
		for _, entry := range entries {
			if entry == nil || len(entry.Key) == 0 || len(entry.Key) > 255 ||
				bytes.Compare(entry.Key, after) <= 0 ||
				len(entry.Value) > maxPoPTraceBytes {
				return errors.New("ACME PoP trace index is corrupt")
			}
			seen++
			if seen > 2*capacity {
				return errors.New("ACME PoP traces exceed configured capacity")
			}
			trace, err := decodePoPTrace(string(entry.Key), entry.Value)
			if err != nil {
				return err
			}
			if err := visit(trace); err != nil {
				return err
			}
			after = append(after[:0], entry.Key...)
		}
		if len(entries) < 32 {
			return nil
		}
	}
}

func (db *DB) ensurePoPTraceAbsent(orderID string) error {
	return db.ensurePoPTraceAbsentContext(context.Background(), orderID)
}

func (db *DB) ensurePoPTraceAbsentContext(ctx context.Context, orderID string) error {
	_, err := db.getBoundedContext(ctx, popTraceTable, []byte(orderID), 1)
	if nosql.IsErrNotFound(err) {
		return nil
	}
	if err != nil {
		return err
	}
	return errors.New("ACME PoP order already has a trace")
}

// The method and profile revisions are explicit because both a final
// specification and an experimental draft can be in use in the same CA.
type popTraceRequest struct {
	Method          string            `json:"method"`
	MethodRevision  string            `json:"methodRevision"`
	Profile         mlkem.Profile     `json:"profile"`
	ProfileRevision string            `json:"profileRevision"`
	Payload         [sha256.Size]byte `json:"payload"`
}

func poPRequestIdentity(profile mlkem.Profile, payload [sha256.Size]byte) popTraceRequest {
	revision := "RFC 9935"
	if profile.IsComposite() {
		revision = "draft-ietf-lamps-pq-composite-kem-24"
	}
	return popTraceRequest{
		Method:          "acme-pop-01",
		MethodRevision:  "draft-ietf-acme-pop-01",
		Profile:         profile,
		ProfileRevision: revision,
		Payload:         payload,
	}
}

func (r popTraceRequest) valid() bool {
	return r.Profile.Available() && r.Payload != [sha256.Size]byte{} &&
		r == poPRequestIdentity(r.Profile, r.Payload)
}

func (r popTraceRequest) matches(o *dbOrder) bool {
	return o != nil && o.PoP != nil && r == poPRequestIdentity(o.PoP.Profile, o.PoP.OrderPayload)
}

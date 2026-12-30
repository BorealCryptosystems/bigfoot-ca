// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/smallstep/nosql"
)

// RecoverBoundPoPOrder observes the pinned effect after authenticating the
// stored account and provisioner. Unknown effects remain processing. Neither
// a missing journal result nor an expired request grants a second signature.
func (db *DB) RecoverBoundPoPOrder(ctx context.Context, accountID, provisionerID, orderID string,
	observer acme.BoundPoPResultAuthority,
) (*acme.Order, error) {
	if db == nil || ctx == nil || accountID == "" || provisionerID == "" || orderID == "" || observer == nil {
		return nil, registry.ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	order, err := db.getPoPDBOrder(ctx, orderID)
	if err != nil {
		return nil, err
	}
	if order.Assignment == nil || order.PoP == nil || !order.PoP.Valid() ||
		order.AccountID != accountID || order.ProvisionerID != provisionerID ||
		order.Status != acme.StatusProcessing {
		return nil, registry.ErrConflict
	}
	account, err := db.getPoPDBAccount(ctx, accountID)
	if err != nil {
		return nil, err
	}
	if account.Status != acme.StatusValid || !accountMatchesPoPProvisioner(account, provisionerID, order.PoP) {
		return nil, registry.ErrConflict
	}
	db.popMu.Lock()
	ready := db.popReady && !db.popPoisoned
	active := db.popFinalizers[orderID] != ""
	db.popMu.Unlock()
	if !ready {
		return nil, registry.ErrUncertain
	}
	if active {
		return nil, acme.ErrPoPFinalizerActive
	}
	// A reserved trace is intentionally not engaged yet. Observe the local
	// finalizer before interpreting that transient phase as a failed effect.
	// Account and order ownership above remain mandatory for this refusal.
	trace, err := db.readPoPTrace(orderID)
	if err != nil {
		return nil, err
	}
	if !trace.matchesOrder(order) || !trace.Engaged ||
		trace.AccountID != accountID || trace.ProvisionerID != provisionerID ||
		trace.Phase != popTraceEngaged && trace.Phase != popTraceSigned && trace.Phase != popTraceStored {
		return nil, registry.ErrConflict
	}
	binding := authority.ACMEOrderBinding{Assignment: *order.Assignment, OrderID: orderID,
		AccountID: accountID, ProvisionerID: provisionerID, InitialPolicyDigest: sha256.Sum256(order.InitialPolicyJSON)}
	result, err := observer.ObserveACMEKEMResult(ctx, binding, order.PoP.SubjectSPKI, trace.Decision)
	if err != nil {
		return nil, err
	}
	raw := result.Chain()
	observed, err := result.KEMResultTime(binding, order.PoP.SubjectSPKI, trace.Decision, raw)
	if err != nil {
		return nil, err
	}
	if len(raw) < 2 || len(raw) > 32 || composite.CheckTransportChain(raw) != nil {
		return nil, registry.ErrInvalid
	}
	chain := make([]*x509.Certificate, len(raw))
	chain[0], _, err = composite.ParseKEMSubjectCertificate(raw[0], issuerDERLimitsPoP())
	if err != nil {
		return nil, err
	}
	for i := 1; i < len(raw); i++ {
		chain[i], err = composite.ParseMixedCertificate(raw[i], issuerDERLimitsPoP())
		if err != nil {
			return nil, err
		}
	}
	if trace.Phase == popTraceEngaged {
		err = retryPoPSQLConflictError(ctx, db, func() error {
			return db.stageSignedPoPOrderOnce(ctx, accountID, provisionerID, orderID, "", chain, true, result)
		})
		if err != nil {
			return nil, err
		}
	} else {
		if !trace.ResultObservedAt.Equal(observed) {
			return nil, registry.ErrConflict
		}
		staged, err := db.readPoPSignedChain(orderID, trace, order)
		if err != nil {
			return nil, err
		}
		if len(staged) != len(raw) {
			return nil, registry.ErrConflict
		}
		for i := range staged {
			if !bytes.Equal(staged[i].Raw, raw[i]) {
				return nil, registry.ErrConflict
			}
		}
	}
	if !observed.Before(order.ExpiresAt) {
		return nil, acme.ErrPoPResultLate
	}
	if err := observer.ConfirmACMEKEMStored(ctx, binding, order.PoP.SubjectSPKI, trace.Decision, result); err != nil {
		return nil, err
	}
	if err := db.stageStoredPoPOrder(ctx, accountID, provisionerID, orderID, "", chain, true); err != nil {
		return nil, err
	}
	return db.publishPoPCertificate(ctx, accountID, provisionerID, orderID, "",
		&acme.Certificate{AccountID: accountID, OrderID: orderID, Leaf: chain[0], Intermediates: chain[1:]}, true)
}

func issuerDERLimitsPoP() composite.DERLimits {
	return composite.DERLimits{MaxBytes: composite.MaxTransportChainDERBytes, MaxDepth: 32, MaxElements: 10000}
}

// RecoverBoundPoPBatch follows only active bounded slots. It runs before the
// single-issuer recovery path, which must never infer a default for bound orders.
func (db *DB) RecoverBoundPoPBatch(ctx context.Context, start, count int, observer acme.BoundPoPResultAuthority) error {
	if db == nil || ctx == nil || observer == nil {
		return registry.ErrInvalid
	}
	db.popMu.Lock()
	capacity := db.popCapacity
	ready := db.popReady && !db.popPoisoned
	db.popMu.Unlock()
	if !ready || start < 0 || start >= capacity || count <= 0 || count > capacity {
		return registry.ErrInvalid
	}
	var first error
	for offset := 0; offset < count; offset++ {
		if err := ctx.Err(); err != nil {
			return errors.Join(first, err)
		}
		ref, err := db.readPoPSlot((start + offset) % capacity)
		if nosql.IsErrNotFound(err) {
			db.reportBoundPoPRecovery((start+offset)%capacity, "", 0)
			continue
		}
		if err != nil {
			return errors.Join(first, err)
		}
		order, err := db.getPoPDBOrder(ctx, ref.OrderID)
		if err != nil {
			return errors.Join(first, err)
		}
		if order.Assignment == nil || order.Status != acme.StatusProcessing {
			db.reportBoundPoPRecovery((start+offset)%capacity, "", 0)
			continue
		}
		_, err = db.RecoverBoundPoPOrder(ctx, order.AccountID, order.ProvisionerID, order.ID, observer)
		if errors.Is(err, acme.ErrPoPFinalizerActive) {
			// Live work is neither uncertainty nor a durable recovery event.
			continue
		}
		// An authenticated current prohibition withholds only this result.
		// Corrupt bindings and storage failures still prevent unsafe startup.
		cause := boundObservationCause(err)
		if err == nil || cause != 0 {
			db.reportBoundPoPRecovery((start+offset)%capacity, order.ID, cause)
		} else if first == nil {
			first = err
		}
	}
	return first
}

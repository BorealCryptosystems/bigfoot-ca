// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

// StageSignedPoPOrder records the exact signed chain before authority storage.
// A failed or ambiguous write prevents that storage; reconciliation owns the
// resulting reservation. The caller must already own the in-process finalizer.
func (db *DB) StageSignedPoPOrder(ctx context.Context, accountID,
	provisionerID, orderID, token string, chain []*x509.Certificate,
) error {
	return retryPoPSQLConflictError(ctx, db, func() error {
		return db.stageSignedPoPOrderOnce(ctx, accountID,
			provisionerID, orderID, token, chain, false, authority.ACMEKEMResultFromContext(ctx))
	})
}

func (db *DB) stageSignedPoPOrderOnce(ctx context.Context, accountID,
	provisionerID, orderID, token string, chain []*x509.Certificate, recovery bool, observation *authority.ObservedACMEResult,
) error {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	if db == nil || ctx == nil || accountID == "" ||
		provisionerID == "" || orderID == "" || (!recovery && token == "") ||
		len(chain) < 2 || len(chain) > 32 {
		return acme.NewError(acme.ErrorMalformedType,
			"invalid signed PoP chain")
	}
	der := make([][]byte, 0, len(chain))
	total := 0
	for _, certificate := range chain {
		if certificate == nil || len(certificate.Raw) == 0 ||
			len(certificate.Raw) > composite.MaxTransportChainDERBytes-total {
			return acme.NewError(acme.ErrorMalformedType,
				"signed PoP chain exceeds the transport bound")
		}
		total += len(certificate.Raw)
		der = append(der, certificate.Raw)
	}
	if chain[0].SerialNumber == nil || chain[0].IsCA ||
		chain[0].KeyUsage != x509.KeyUsageKeyEncipherment ||
		composite.CheckKEMIssuer(chain[0], chain[1]) != nil {
		return acme.NewErrorISE("signed PoP certificate is invalid")
	}
	if _, err := mlkem.ParseSPKI(chain[0].RawSubjectPublicKeyInfo); err != nil {
		return acme.NewErrorISE("signed PoP subject key is invalid")
	}
	encodedDER, err := json.Marshal(der)
	if err != nil {
		return err
	}
	db.accountMu.Lock()
	defer db.accountMu.Unlock()
	db.popMu.Lock()
	defer db.popMu.Unlock()
	quarantined, err := db.poPTracePreservationQuarantinedContext(ctx)
	if err != nil {
		return err
	}
	if !quarantined {
		if err := db.capturePoPSQLGenerationContext(ctx); err != nil {
			return err
		}
		defer db.clearPoPSQLGeneration()
	}
	if recovery && db.popFinalizers[orderID] != "" || !recovery && !db.poPFinalizerOwns(orderID, token) {
		return acme.NewError(acme.ErrorUnauthorizedType,
			"PoP finalizer is no longer authorized")
	}
	account, accountRaw, err := db.readPoPAccountForMutation(ctx, accountID)
	if err != nil {
		return acme.WrapErrorISE(err, "PoP account is unavailable after signing")
	}
	order, err := db.getPoPDBOrder(ctx, orderID)
	if err != nil {
		return err
	}
	if order.PoP == nil || !order.PoP.Valid() ||
		order.AccountID != accountID ||
		order.ProvisionerID != provisionerID ||
		order.Status != acme.StatusProcessing && order.Status != acme.StatusInvalid ||
		!bytes.Equal(chain[0].RawSubjectPublicKeyInfo, order.PoP.SubjectSPKI) ||
		!popRecoveryIdentityMatches(order, chain[0]) {
		return acme.NewError(acme.ErrorUnauthorizedType,
			"PoP order is no longer eligible for storage")
	}
	traceRaw, err := db.getBoundedContext(ctx, popTraceTable, []byte(orderID), maxPoPTraceBytes)
	if err != nil {
		return acme.WrapErrorISE(err, "PoP signing intent is unavailable")
	}
	trace, err := decodePoPTrace(orderID, traceRaw)
	if err != nil ||
		(trace.Phase != popTraceEngaged &&
			!(trace.Phase == popTraceIncident && trace.Serial == "" &&
				trace.Engaged)) ||
		(order.Status == acme.StatusInvalid && trace.Phase != popTraceIncident) ||
		!trace.matchesOrder(order) ||
		trace.Decision.Serial != chain[0].SerialNumber.String() ||
		trace.Decision.IssuerFingerprint != sha256.Sum256(chain[1].Raw) ||
		trace.AccountID != accountID ||
		trace.ProvisionerID != provisionerID ||
		!recovery && trace.FinalizerID != token {
		return acme.NewErrorISE("PoP reservation trace is inconsistent")
	}
	if trace.Phase == popTraceEngaged && !quarantined {
		ref, err := db.readPoPSlotContext(ctx, trace.Slot)
		if err != nil {
			return err
		}
		if ref.OrderID != orderID {
			return acme.NewErrorISE("PoP reservation slot is inconsistent")
		}
	}
	if _, err := db.getBoundedContext(ctx, popTraceDERTable, []byte(orderID), 1); !nosql.IsErrNotFound(err) {
		if err == nil {
			return errors.New("PoP signed chain already exists")
		}
		return err
	}
	blocked := quarantined || trace.Phase == popTraceIncident || account.Status != acme.StatusValid ||
		!accountMatchesPoPProvisioner(account, provisionerID, order.PoP)
	if trace.Phase != popTraceIncident {
		trace.Phase = popTraceSigned
	}
	trace.Serial = chain[0].SerialNumber.String()
	trace.DERHash = sha256.Sum256(encodedDER)
	observedAt, err := db.orderNow(ctx)
	if err != nil {
		return err
	}
	if order.Assignment != nil {
		binding := authority.ACMEOrderBinding{
			Assignment:          *order.Assignment,
			OrderID:             order.ID,
			AccountID:           order.AccountID,
			ProvisionerID:       order.ProvisionerID,
			InitialPolicyDigest: sha256.Sum256(order.InitialPolicyJSON),
		}
		completed, err := observation.KEMResultTime(binding, order.PoP.SubjectSPKI, trace.Decision, der)
		if err != nil {
			return err
		}
		trace.ResultObservedAt = completed.UTC()
	} else {
		blocked = blocked || !observedAt.Before(order.ExpiresAt)
	}
	trace.UpdatedAt = observedAt.UTC()
	encodedTrace, err := json.Marshal(trace)
	if err != nil {
		return err
	}
	tx := new(database.Tx)
	if db.sqlShared {
		tx.Cmp(accountTable, []byte(accountID), accountRaw)
	}
	if err := trace.compareSerial(tx); err != nil {
		return err
	}
	tx.Cmp(popTraceTable, []byte(orderID), traceRaw)
	tx.Set(popTraceTable, []byte(orderID), encodedTrace)
	tx.Cmp(popTraceDERTable, []byte(orderID), nil)
	tx.Set(popTraceDERTable, []byte(orderID), encodedDER)
	update := db.updatePoPAtomicContext
	if quarantined {
		update = db.updatePoPAtomicNoGenerationContext
	}
	if err := update(ctx, tx); err != nil {
		return err
	}
	if order.Assignment != nil && !trace.ResultObservedAt.Before(order.ExpiresAt) {
		return acme.ErrPoPResultLate
	}
	if blocked {
		// The exact HSM result is durable. Do not begin authority storage
		// when the order lost eligibility before this boundary.
		return acme.NewError(acme.ErrorUnauthorizedType,
			"PoP signed result requires reconciliation")
	}
	return nil
}

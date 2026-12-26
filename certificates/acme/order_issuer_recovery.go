// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package acme

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"reflect"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
)

type boundLocalRecoveryStore interface {
	ClassicLocalV3FinalizationStore
	GetClassicLocalFinalizationIntent(context.Context, string) (ClassicLocalFinalizationIntent, [32]byte, error)
}

// ReconcileBoundFinalization observes a processing order after authenticated
// account/provisioner routing. It can publish the original result but never
// sign or reserve a new operation. Unknown effects retain processing status.
func (o *Order) ReconcileBoundFinalization(ctx context.Context, database DB, auth CertificateAuthority, p Provisioner) error {
	if o != nil && o.PoP != nil && o.Assignment != nil {
		return o.reconcileBoundPoP(ctx, database, auth, p)
	}
	return o.reconcileBoundFinalization(ctx, database, auth, p, nil)
}

func (o *Order) reconcileBoundFinalization(ctx context.Context, database DB, auth CertificateAuthority, p Provisioner, expectedCSR *[32]byte) error {
	if o == nil {
		return NewErrorISE("bound order is unavailable")
	}
	if o.Assignment == nil || o.Status != StatusProcessing {
		return nil
	}
	if ctx == nil || database == nil || p == nil || p.GetID() != o.ProvisionerID ||
		!o.Assignment.Valid() || o.PoP != nil || o.MTC != nil {
		return NewError(ErrorUnauthorizedType, "bound order observation is unavailable")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	account, err := database.GetAccount(ctx, o.AccountID)
	if err != nil {
		return WrapErrorISE(err, "bound order account lookup failed")
	}
	if account == nil || account.ID != o.AccountID ||
		account.ProvisionerID != o.ProvisionerID || account.Status != StatusValid {
		return NewError(ErrorUnauthorizedType, "bound order account is unavailable")
	}
	store, ok := database.(boundLocalRecoveryStore)
	if !ok {
		return NewErrorISE("bound observation journal is unavailable")
	}
	active, err := store.ClassicLocalV3Active()
	if err != nil {
		return WrapErrorISE(err, "bound observation journal lookup failed")
	}
	if !active {
		return NewErrorISE("bound observation journal is unavailable")
	}
	signer, ok := auth.(issuerOrderAuthority)
	if !ok || !signer.UsesIssuerRuntime() {
		return NewErrorISE("bound result observer is unavailable")
	}
	intent, digest, err := store.GetClassicLocalFinalizationIntent(ctx, o.ID)
	if err != nil {
		// The intent and order are bounded, separate reads. A competing
		// abandonment can commit between them, so the intent lookup may
		// observe either absence or a changed order. Only the exact durable
		// refusal below permits acknowledgement of that completed transition.
		refreshed, readErr := o.refreshBoundRefusal(ctx, database)
		if readErr != nil {
			// WrapError preserves an existing ACME problem and would select
			// only one member of this joined diagnostic. Keep both private
			// causes in a fresh, generic server problem instead.
			return newError(ErrorServerInternalType,
				fmt.Errorf("bound intent and refusal lookup failed: %w", errors.Join(err, readErr)))
		}
		if refreshed {
			return nil
		}
		return WrapErrorISE(err, "bound finalization intent is unavailable")
	}
	if intent.OrderID != o.ID || intent.AccountID != o.AccountID || intent.ProvisionerID != o.ProvisionerID ||
		!reflect.DeepEqual(intent.Assignment, o.Assignment) || intent.CSR == nil {
		return NewErrorISE("bound finalization intent differs")
	}
	der := intent.CSR.RawDER()
	hash := sha256.Sum256(der)
	if expectedCSR != nil && *expectedCSR != hash {
		return NewError(ErrorBadCSRType, "order is processing a different CSR")
	}
	observed, err := signer.ObserveACMEResult(ctx, authority.ACMEOrderBinding{
		Assignment:          *intent.Assignment,
		OrderID:             intent.OrderID,
		AccountID:           intent.AccountID,
		ProvisionerID:       intent.ProvisionerID,
		InitialPolicyDigest: sha256.Sum256(o.InitialPolicyJSON),
	}, der, intent.Serial, intent.IssuerFingerprint)
	if errors.Is(err, authority.ErrACMEIntentUnobserved) {
		// Absence at the registry alone proves nothing. The local CAS must
		// exclude a departure and a result together; every bound producer
		// acquires this departure before reserving or signing at the issuer.
		aborted, abortErr := store.AbortClassicLocalBeforeSigning(ctx, o.ID)
		if abortErr == nil {
			*o = *aborted
			return nil
		}
		// A competing terminal transition can change the quota or order
		// between these bounded reads, before the transaction is prepared.
		// Acknowledge only its exact durable refusal, irrespective of the
		// stage at which our attempt noticed the conflict.
		refreshed, readErr := o.refreshBoundRefusal(ctx, database)
		if readErr != nil {
			return readErr
		}
		if refreshed || errors.Is(abortErr, ErrClassicLocalAbortUnproven) {
			return nil
		}
		return WrapErrorISE(abortErr, "bound reservation reconciliation failed")
	}
	if errors.Is(err, registry.ErrUncertain) {
		// A missing result is not a definitive refusal or a signing grant.
		return nil
	}
	if errors.Is(err, authority.ErrACMEResultWithheld) {
		return WrapError(ErrorOrderNotReadyType, err, "bound result delivery is withheld")
	}
	if err != nil {
		return WrapErrorISE(err, "bound signed result is unavailable")
	}
	recovered := ClassicLocalRecoveredResult{
		Assignment:          intent.Assignment,
		OrderID:             intent.OrderID,
		AccountID:           intent.AccountID,
		ProvisionerID:       intent.ProvisionerID,
		CSR:                 intent.CSR,
		CSRHash:             hash,
		IssuerFingerprint:   intent.IssuerFingerprint,
		Serial:              intent.Serial,
		IntentDigest:        digest,
		ChainDER:            observed.Chain(),
		CertificateDataJSON: intent.CertificateDataJSON,
	}
	return persistClassicSignedResult(ctx, o, signer, ClassicLocalValidationView(recovered),
		func(ctx context.Context) error {
			return store.RecordClassicLocalSignedResult(ctx, ClassicLocalSignedResult{
				RegistryResult:      observed,
				OrderID:             intent.OrderID,
				AccountID:           intent.AccountID,
				ProvisionerID:       intent.ProvisionerID,
				CSRHash:             hash,
				IssuerFingerprint:   intent.IssuerFingerprint,
				Serial:              intent.Serial,
				IntentDigest:        digest,
				ChainDER:            recovered.ChainDER,
				CertificateDataJSON: intent.CertificateDataJSON,
			})
		},
		func(ctx context.Context) (*Order, error) {
			return store.PublishClassicLocalSignedResult(ctx, o.ID)
		})
}

// A concurrent observer can complete the same safe refusal and delete its
// unused intent. Only the exact persisted terminal order is acknowledged;
// a missing intent or a storage error alone never becomes success.
func (o *Order) refreshBoundRefusal(ctx context.Context, db DB) (bool, error) {
	fresh, err := db.GetOrder(ctx, o.ID)
	if err != nil {
		return false, WrapErrorISE(err, "bound refusal lookup failed")
	}
	if fresh != nil && fresh.ID == o.ID && fresh.AccountID == o.AccountID &&
		fresh.ProvisionerID == o.ProvisionerID && reflect.DeepEqual(fresh.Assignment, o.Assignment) &&
		fresh.Status == StatusInvalid && fresh.CertificateID == "" && fresh.Error != nil &&
		fresh.Error.Type == NewError(ErrorOrderNotReadyType, "").Type {
		*o = *fresh
		return true, nil
	}
	return false, nil
}

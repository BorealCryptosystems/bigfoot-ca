// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package acme

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"reflect"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	certdb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/errs"
)

type issuerOrderAuthority interface {
	UsesIssuerRuntime() bool
	ObserveACMEResult(context.Context, authority.ACMEOrderBinding, []byte, string, [32]byte) (*authority.ObservedACMEResult, error)
	PrepareACMEIssuer(context.Context, authority.ACMEOrderBinding, []byte) (*authority.PreparedACMEIssuer, error)
	StoreClassicSQLCertificate(context.Context, certdb.ClassicSQLCACertificate) error
}

type boundFinalizationStore interface {
	ClassicLocalV3FinalizationStore
	BoundFinalizationV3Active() (bool, error)
}

func (o *Order) checkFinalizationAuthority(auth CertificateAuthority) error {
	if o == nil {
		return NewError(ErrorOrderNotReadyType, "order is unavailable")
	}
	if o.Assignment == nil {
		return o.CheckSingleIssuerFinalization(auth)
	}
	a, ok := auth.(issuerOrderAuthority)
	if !ok || !a.UsesIssuerRuntime() || !o.Assignment.Valid() || o.PoP != nil || o.MTC != nil {
		return NewError(ErrorOrderNotReadyType, "bound order issuer is unavailable")
	}
	return nil
}

// FinalizeBound retains the exact verified signed request while reusing the
// ordinary order, identifier, attestation, CAA and template checks. The order
// owns the issuer choice; neither the CSR type nor the listener default does.
func (o *Order) FinalizeBound(ctx context.Context, db DB, request casapi.X509Request, auth CertificateAuthority, p Provisioner) error {
	if o == nil || o.Assignment == nil {
		return NewError(ErrorOrderNotReadyType, "bound order is required")
	}
	csr, err := request.SignatureProjection()
	if err != nil {
		return NewError(ErrorBadCSRType, "invalid signed request")
	}
	return o.finalize(ctx, db, csr, auth, nil, nil, nil, nil, request, p)
}

func (o *Order) finalizeBoundLocal(ctx context.Context, database DB, csr *x509.CertificateRequest,
	auth CertificateAuthority, p Provisioner, options provisioner.SignOptions, signOps []provisioner.SignOption,
) error {
	store, ok := database.(boundFinalizationStore)
	if !ok {
		return NewErrorISE("bound finalization journal is unavailable")
	}
	active, err := store.BoundFinalizationV3Active()
	if err != nil {
		return WrapErrorISE(err, "bound local finalization lookup failed")
	}
	if !active {
		return NewErrorISE("bound local finalization is unavailable")
	}
	signer, ok := auth.(issuerOrderAuthority)
	if !ok || !signer.UsesIssuerRuntime() || o.Assignment == nil {
		return NewErrorISE("bound issuer is unavailable")
	}
	prepared, err := signer.PrepareACMEIssuer(ctx, authority.ACMEOrderBinding{
		Assignment: *o.Assignment, OrderID: o.ID, AccountID: o.AccountID, ProvisionerID: o.ProvisionerID,
		InitialPolicyDigest: sha256.Sum256(o.InitialPolicyJSON),
	}, o.InitialPolicyJSON)
	if err != nil {
		return WrapError(ErrorOrderNotReadyType, err, "bound issuer is unavailable")
	}
	serial, err := newClassicSQLSerial()
	if err != nil {
		return err
	}
	intent := ClassicLocalFinalizationIntent{
		Assignment: o.Assignment, OrderID: o.ID, AccountID: o.AccountID, ProvisionerID: o.ProvisionerID,
		CSR: RoutedSignatureCSR{DER: csr.Raw}, Serial: serial, IssuerFingerprint: prepared.IssuerFingerprint(),
		CertificateDataJSON: prepared.CertificateData(),
	}
	var digest [32]byte
	dispatchAttempted := false
	hash := sha256.Sum256(csr.Raw)
	cb := authority.PreauthorizedSignCallbacks{
		Serial: serial, CSRHash: hash, IssuerFingerprint: intent.IssuerFingerprint,
		BeforeSign: func(ctx context.Context) error {
			// Once reservation begins, even an unchanged in-memory order
			// cannot prove absence of a durable effect after an I/O failure.
			dispatchAttempted = true
			reserved, ref, err := store.ReserveClassicLocalFinalization(ctx, intent)
			if err != nil {
				return err
			}
			*o = *reserved
			digest = ref
			err = store.BeginClassicLocalSigning(ctx, intent, digest)
			return o.boundDepartureOutcome(ctx, database, store, err)
		},
		AfterSign: func(ctx context.Context, der [][]byte, metadata []byte) error {
			observation, err := signer.ObserveACMEResult(ctx, authority.ACMEOrderBinding{
				Assignment:          *intent.Assignment,
				OrderID:             intent.OrderID,
				AccountID:           intent.AccountID,
				ProvisionerID:       intent.ProvisionerID,
				InitialPolicyDigest: sha256.Sum256(o.InitialPolicyJSON),
			}, csr.Raw, serial, intent.IssuerFingerprint)
			if err != nil {
				return err
			}
			recovered := ClassicLocalRecoveredResult{
				Assignment: intent.Assignment, OrderID: intent.OrderID, AccountID: intent.AccountID,
				ProvisionerID: intent.ProvisionerID, CSR: intent.CSR, CSRHash: hash,
				IssuerFingerprint: intent.IssuerFingerprint, Serial: serial, IntentDigest: digest,
				ChainDER: der, CertificateDataJSON: metadata,
			}
			return persistClassicSignedResult(ctx, o, signer, ClassicLocalValidationView(recovered),
				func(ctx context.Context) error {
					return store.RecordClassicLocalSignedResult(ctx, ClassicLocalSignedResult{
						RegistryResult: observation,
						OrderID:        intent.OrderID, AccountID: intent.AccountID, ProvisionerID: intent.ProvisionerID,
						CSRHash: hash, IssuerFingerprint: intent.IssuerFingerprint, Serial: serial,
						IntentDigest: digest, ChainDER: der, CertificateDataJSON: metadata,
					})
				},
				func(ctx context.Context) (*Order, error) {
					return store.PublishClassicLocalSignedResult(ctx, o.ID)
				})
		},
	}
	check := func(s *registry.Store, leaf *x509.Certificate, grant registry.Authorization) (registry.Authorization, error) {
		if err := validateRenderedOrderIdentifiers(o, leaf, csr); err != nil {
			return registry.Authorization{}, err
		}
		return o.ClassifyFinalization(ctx, database, p, s, grant, csr.Raw)
	}
	_, err = prepared.Sign(ctx, csr.Raw, options, cb, check, signOps...)
	if err != nil {
		var refusal *errs.Error
		denied := errors.Is(err, registry.ErrConflict) ||
			errors.As(err, &refusal) && refusal.StatusCode() == http.StatusForbidden
		if !dispatchAttempted && o.Status == StatusReady && denied {
			return WrapError(ErrorUnauthorizedType, err, "issuer policy refused finalization")
		}
		return err
	}
	if o.Status != StatusValid || o.CertificateID == "" {
		return NewErrorISE("bound publication is incomplete")
	}
	return nil
}

// A finalized order remains immutable. A different valid CSR cannot turn a
// repeat finalize into an apparent acknowledgment for a different request.
func (o *Order) checkBoundCompletedCSR(ctx context.Context, database DB, hash [32]byte) error {
	store, ok := database.(interface {
		GetClassicLocalSignedResult(context.Context, string) (ClassicLocalRecoveredResult, error)
	})
	if !ok {
		return NewErrorISE("bound order result is unavailable")
	}
	result, err := store.GetClassicLocalSignedResult(ctx, o.ID)
	if err != nil {
		return WrapErrorISE(err, "bound order result lookup failed")
	}
	if result.AccountID != o.AccountID || result.ProvisionerID != o.ProvisionerID ||
		!reflect.DeepEqual(result.Assignment, o.Assignment) {
		return NewErrorISE("bound order result differs")
	}
	if result.CSRHash != hash {
		return NewError(ErrorBadCSRType, "order was finalized with a different CSR")
	}
	return nil
}

// A refusal of this order does not by itself describe an issuance outcome.
// The fixed public detail contains no storage cause, identity or request data.
func abandonedBoundOrder() *Error {
	return NewDetailedError(ErrorOrderNotReadyType, "bound order has been abandoned")
}

// Reconcile a failed departure only against the exact durable terminal order.
// A read error or a missing intent alone cannot prove an abandonment.
func (o *Order) boundDepartureOutcome(ctx context.Context, database DB, store ClassicLocalV3FinalizationStore, departureErr error) error {
	if departureErr == nil {
		return nil
	}
	if errors.Is(departureErr, ErrClassicLocalSigningDenied) {
		aborted, abortErr := store.AbortClassicLocalBeforeSigning(ctx, o.ID)
		if abortErr == nil {
			*o = *aborted
			return abandonedBoundOrder()
		}
		departureErr = errors.Join(departureErr, abortErr)
	}
	refreshed, readErr := o.refreshBoundRefusal(ctx, database)
	if readErr != nil {
		return newError(ErrorServerInternalType,
			fmt.Errorf("bound departure and refusal lookup failed: %w", errors.Join(departureErr, readErr)))
	}
	if refreshed {
		return abandonedBoundOrder()
	}
	return departureErr
}

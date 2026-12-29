// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package acme

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"sync"
	"sync/atomic"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/issuer"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
)

var ErrMTCOrderState = errors.New("acme: MTC order and journal disagree")

type mtcIssuedOrderRecovery interface {
	RecoverIssuedMTCOrder(context.Context, string, string, string,
		MTCOrderBinding, *Certificate, effect.Claim,
		authoritydb.AuthDB) (*Order, error)
}

type mtcInvalidEngagementReader interface {
	MTCInvalidOrderHasEngagement(context.Context, string, string,
		MTCOrderBinding) (bool, error)
}

type mtcReconciledOrderStore interface {
	MarkMTCOrderReconciled(context.Context, ledger.ACMEOrderRef,
		effect.Claim, authoritydb.AuthDB) error
}

// MTCCompletionService reconciles one local ACME database with one MTC log.
// It owns no goroutine: the CA must supervise Run and stop it before closing
// the authority, ACME database or journal. Only one active CA may write them.
type MTCCompletionService struct {
	db        DB
	store     MTCOrderStore
	authority *authority.Authority
	issuer    *issuer.Issuer
	pageSize  int
	cursor    [32]byte
	mu        sync.Mutex
	running   atomic.Bool
}

// NewMTCCompletionService requires the same ACME database used by the HTTP
// routes and a configured page size. The page size is a maximum, not an
// allocation of certificate or order data.
func NewMTCCompletionService(db DB, a *authority.Authority,
	engine *issuer.Issuer, pageSize int,
) (*MTCCompletionService, error) {
	store, ok := db.(MTCOrderStore)
	if !ok || a == nil || engine == nil || engine.Origin() == "" ||
		pageSize <= 0 {
		return nil, ErrMTCOrderState
	}
	return &MTCCompletionService{
		db: db, store: store, authority: a,
		issuer: engine, pageSize: pageSize,
	}, nil
}

// Step processes at most one page of durable references. An unappended ready
// reservation remains client-retryable. An appended request is reconciled
// independently of subsequent HTTP requests or order polling.
func (s *MTCCompletionService) Step(ctx context.Context) (int, error) {
	if s == nil || ctx == nil || ctx.Err() != nil {
		return 0, context.Canceled
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	refs, err := s.issuer.ACMEOrdersAfter(s.cursor, s.pageSize)
	if err != nil {
		return 0, err
	}
	if len(refs) == 0 {
		s.cursor = [32]byte{}
		return 0, nil
	}
	examined := 0
	for _, ref := range refs {
		if err := s.reconcile(ctx, ref); err != nil {
			return examined, fmt.Errorf("MTC order %s: %w", ref.OrderID, err)
		}
		examined++
		s.cursor = ref.RequestID
	}
	return examined, nil
}

func (s *MTCCompletionService) reconcile(ctx context.Context,
	ref ledger.ACMEOrderRef,
) error {
	if ref.Origin != "" && ref.Origin != s.issuer.Origin() {
		return ErrMTCOrderState
	}
	order, err := s.db.GetOrder(ctx, ref.OrderID)
	if err != nil {
		return err
	}
	binding := MTCOrderBinding{
		Origin: ref.Origin, RequestID: ref.RequestID, CSRHash: ref.CSRHash,
	}
	if order.AccountID != ref.AccountID ||
		order.ProvisionerID != ref.ProvisionerID ||
		order.MTC == nil || *order.MTC != binding {
		return ErrMTCOrderState
	}
	if order.Status == StatusValid {
		if order.CertificateID != "mtc-"+order.ID {
			return ErrMTCOrderState
		}
		cert, err := s.db.GetCertificate(ctx, order.CertificateID)
		if err != nil || cert == nil || cert.Leaf == nil ||
			cert.AccountID != ref.AccountID || cert.OrderID != ref.OrderID {
			return ErrMTCOrderState
		}
		der, found, err := s.issuer.StoredACMECertificate(ref.RequestID)
		if err != nil || !found || !bytes.Equal(der, cert.Leaf.Raw) {
			return ErrMTCOrderState
		}
		return s.forgetReconciled(ctx, ref)
	}
	if order.Status == StatusInvalid {
		return s.reconcileInvalid(ctx, ref, order)
	}
	if err := order.UpdateStatus(ctx, s.db); err != nil {
		return err
	}
	if order.Status == StatusInvalid {
		return s.reconcileInvalid(ctx, ref, order)
	}
	submitted, err := s.issuer.ACMEOrderSubmitted(ref.RequestID)
	if err != nil {
		return err
	}
	if !submitted {
		if order.Status != StatusReady && order.Status != StatusProcessing {
			return ErrMTCOrderState
		}
		return nil
	}
	if order.Status == StatusReady {
		order, err = s.store.MarkMTCOrderProcessing(ctx, order.ID,
			ref.AccountID, ref.ProvisionerID, binding)
		if err != nil {
			return err
		}
	}
	if order.Status != StatusProcessing {
		return ErrMTCOrderState
	}
	if acmeSharedSQL(s.db) {
		completed, err := s.reconcileHistorical(ctx, ref, nil)
		if err != nil {
			return err
		}
		if completed {
			return s.forgetReconciled(ctx, ref)
		}
	}
	now, err := acmeDecisionNow(ctx, s.db)
	if err != nil {
		return err
	}
	if !acmeSharedSQL(s.db) {
		der, found, err := s.authority.RegisterVerifiedStoredMTC(ctx,
			s.issuer, ref.RequestID, ref.ProvisionerID, now)
		if err != nil {
			return err
		}
		if found {
			return s.finishEmbeddedMTC(ctx, ref, binding, der)
		}
	}
	// A new completion can sign a subtree. An expired order waits for a
	// previously completed certificate instead of authorizing another effect.
	if !now.Before(order.ExpiresAt) {
		return nil
	}
	if acmeSharedSQL(s.db) {
		account, err := s.db.GetAccount(ctx, ref.AccountID)
		if err != nil {
			return err
		}
		if account == nil || account.Status != StatusValid {
			return nil
		}
	}
	var der []byte
	if acmeSharedSQL(s.db) {
		der, err = s.issuer.Complete(ctx, ref.RequestID, now)
	} else {
		der, err = s.authority.CompleteMTCWithContext(ctx, s.issuer,
			ref.RequestID, now)
	}
	if errors.Is(err, issuer.ErrPending) {
		return nil
	}
	if err != nil {
		return err
	}
	if acmeSharedSQL(s.db) {
		completed, err := s.reconcileHistorical(ctx, ref, der)
		if err != nil {
			return err
		}
		if !completed {
			return ErrMTCOrderState
		}
		return s.forgetReconciled(ctx, ref)
	}
	return s.finishEmbeddedMTC(ctx, ref, binding, der)
}

func (s *MTCCompletionService) finishEmbeddedMTC(ctx context.Context,
	ref ledger.ACMEOrderRef, binding MTCOrderBinding, der []byte,
) error {
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return err
	}
	chain, err := s.issuer.ACMECertificateChain()
	if err != nil {
		return err
	}
	_, err = s.store.CompleteMTCOrder(ctx, ref.OrderID,
		ref.AccountID, ref.ProvisionerID, binding, &Certificate{
			AccountID: ref.AccountID, OrderID: ref.OrderID,
			Leaf: leaf, Intermediates: chain,
		})
	if err != nil {
		return err
	}
	return s.forgetReconciled(ctx, ref)
}

func (s *MTCCompletionService) reconcileInvalid(ctx context.Context,
	ref ledger.ACMEOrderRef, order *Order,
) error {
	if order.CertificateID != "" {
		return ErrMTCOrderState
	}
	if acmeSharedSQL(s.db) {
		submitted, err := s.issuer.ACMEOrderSubmitted(ref.RequestID)
		if err != nil {
			return err
		}
		if !submitted {
			return s.forgetReconciled(ctx, ref)
		}
		completed, err := s.reconcileHistorical(ctx, ref, nil)
		if err != nil {
			return err
		}
		if completed {
			return s.forgetReconciled(ctx, ref)
		}
		reader, ok := s.store.(mtcInvalidEngagementReader)
		if !ok {
			return ErrMTCOrderState
		}
		engaged, err := reader.MTCInvalidOrderHasEngagement(ctx,
			ref.OrderID, ref.AccountID, MTCOrderBinding{
				Origin: ref.Origin, RequestID: ref.RequestID, CSRHash: ref.CSRHash,
			})
		if err != nil {
			return err
		}
		if !engaged {
			return s.forgetReconciled(ctx, ref)
		}
		return fmt.Errorf("submitted invalid MTC order requires reconciliation: %w",
			ErrMTCOrderState)
	}
	log.Print("MTC ACME order is invalid. Any journal entry remains auditable.")
	return s.forgetReconciled(ctx, ref)
}

func (s *MTCCompletionService) reconcileHistorical(ctx context.Context,
	ref ledger.ACMEOrderRef, expected []byte,
) (bool, error) {
	store, ok := s.store.(mtcIssuedOrderRecovery)
	if !ok {
		return false, ErrMTCOrderState
	}
	now, err := acmeDecisionNow(ctx, s.db)
	if err != nil {
		return false, err
	}
	localDER, local, err := s.issuer.StoredACMECertificate(ref.RequestID)
	if err != nil {
		return false, err
	}
	if local {
		// Complete's stored-certificate path only reconciles the existing
		// SQL persistence claim. It never reserves a new signature or claim.
		completedDER, err := s.issuer.Complete(ctx, ref.RequestID, now)
		if err != nil {
			return false, err
		}
		if !bytes.Equal(completedDER, localDER) {
			return false, ErrMTCOrderState
		}
	}
	der, claim, found, err := s.authority.RegisterVerifiedHistoricalMTC(
		ctx, s.issuer, ref.RequestID, ref.ProvisionerID, now)
	if err != nil || !found {
		return false, err
	}
	if len(expected) != 0 && !bytes.Equal(der, expected) {
		return false, ErrMTCOrderState
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return false, err
	}
	chain, err := s.issuer.ACMECertificateChain()
	if err != nil {
		return false, err
	}
	_, err = store.RecoverIssuedMTCOrder(ctx, ref.OrderID,
		ref.AccountID, ref.ProvisionerID,
		MTCOrderBinding{Origin: ref.Origin, RequestID: ref.RequestID, CSRHash: ref.CSRHash},
		&Certificate{
			AccountID: ref.AccountID, OrderID: ref.OrderID,
			Leaf: leaf, Intermediates: chain,
		}, claim, s.authority.GetDatabase())
	return err == nil, err
}

func (s *MTCCompletionService) forgetReconciled(ctx context.Context,
	ref ledger.ACMEOrderRef,
) error {
	if !acmeSharedSQL(s.db) {
		return s.issuer.ForgetACMEOrder(ref)
	}
	store, ok := s.store.(mtcReconciledOrderStore)
	if !ok {
		return ErrMTCOrderState
	}
	if ref.Origin != "" && ref.Origin != s.issuer.Origin() {
		return ErrMTCOrderState
	}
	order, err := s.db.GetOrder(ctx, ref.OrderID)
	if err != nil || order == nil || order.AccountID != ref.AccountID ||
		order.ProvisionerID != ref.ProvisionerID ||
		order.MTC == nil ||
		*order.MTC != (MTCOrderBinding{
			Origin: ref.Origin, RequestID: ref.RequestID, CSRHash: ref.CSRHash,
		}) {
		return ErrMTCOrderState
	}
	var completion effect.Claim
	switch order.Status {
	case StatusValid:
		if order.CertificateID != "mtc-"+ref.OrderID {
			return ErrMTCOrderState
		}
		certificate, err := s.db.GetCertificate(ctx, order.CertificateID)
		if err != nil || certificate == nil || certificate.Leaf == nil {
			return ErrMTCOrderState
		}
		now, err := acmeDecisionNow(ctx, s.db)
		if err != nil {
			return err
		}
		der, claim, found, err := s.authority.RegisterVerifiedHistoricalMTC(
			ctx, s.issuer, ref.RequestID, ref.ProvisionerID, now)
		if err != nil || !found ||
			!bytes.Equal(der, certificate.Leaf.Raw) {
			return ErrMTCOrderState
		}
		completion = claim
	case StatusInvalid:
		if order.CertificateID != "" {
			return ErrMTCOrderState
		}
		reader, ok := s.store.(mtcInvalidEngagementReader)
		if !ok {
			return ErrMTCOrderState
		}
		engaged, err := reader.MTCInvalidOrderHasEngagement(ctx,
			ref.OrderID, ref.AccountID, *order.MTC)
		if err != nil || engaged {
			return ErrMTCOrderState
		}
	default:
		return ErrMTCOrderState
	}
	if err := s.issuer.ForgetACMEOrder(ref); err != nil {
		return err
	}
	_, found, err := s.issuer.ACMEOrderByRequestID(ref.RequestID)
	if err != nil || found {
		return ErrMTCOrderState
	}
	return store.MarkMTCOrderReconciled(ctx, ref, completion,
		s.authority.GetDatabase())
}

// Run performs bounded, supervised retries. The caller cancels ctx at CA
// shutdown; a persistent error stops the loop and must be diagnosed.
func (s *MTCCompletionService) Run(ctx context.Context,
	interval time.Duration, maxRetries int,
) error {
	if s == nil || ctx == nil || interval <= 0 || maxRetries < 0 ||
		!s.running.CompareAndSwap(false, true) {
		return ErrMTCOrderState
	}
	defer s.running.Store(false)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	failures := 0
	for {
		_, err := s.Step(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			failures++
			if failures > maxRetries {
				return fmt.Errorf("MTC ACME completion stopped after %d failures: %w",
					failures, err)
			}
		} else {
			failures = 0
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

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
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/issuer"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
)

var ErrMTCOrderState = errors.New("acme: MTC order and journal disagree")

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
	order, err := s.db.GetOrder(ctx, ref.OrderID)
	if err != nil {
		return err
	}
	binding := MTCOrderBinding{
		RequestID: ref.RequestID, CSRHash: ref.CSRHash,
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
		return s.issuer.ForgetACMEOrder(ref)
	}
	if order.Status == StatusInvalid {
		if order.CertificateID != "" {
			return ErrMTCOrderState
		}
		log.Printf("MTC ACME order %s is invalid; journal entry, if any, remains auditable", order.ID)
		return s.issuer.ForgetACMEOrder(ref)
	}
	if err := order.UpdateStatus(ctx, s.db); err != nil {
		return err
	}
	if order.Status == StatusInvalid {
		log.Printf("MTC ACME order %s expired before completion; journal entry, if any, remains auditable", order.ID)
		return s.issuer.ForgetACMEOrder(ref)
	}
	submitted, err := s.issuer.ACMEOrderSubmitted(ref.RequestID)
	if err != nil {
		return err
	}
	if !submitted {
		if order.Status != StatusReady {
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
	der, err := s.authority.CompleteMTCWithContext(ctx, s.issuer,
		ref.RequestID, time.Now())
	if errors.Is(err, issuer.ErrPending) {
		return nil
	}
	if err != nil {
		return err
	}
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
	return s.issuer.ForgetACMEOrder(ref)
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

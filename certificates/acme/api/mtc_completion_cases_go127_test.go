// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmeNoSQL "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/issuer"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/worker"
)

func exerciseStoredMTCRecovery(t *testing.T, ctx context.Context,
	store *acmeNoSQL.DB, ca *authority.Authority, engine *issuer.Issuer,
	checkpointWorker *worker.Worker, csr *x509.CertificateRequest,
	providerID string, options []provisioner.SignOption,
	createReadyOrder func(time.Time) *acme.Order,
) {
	t.Helper()
	order := createReadyOrder(time.Now().Add(10 * time.Second))
	binding := acme.MTCOrderBinding{
		RequestID: sha256.Sum256([]byte("completed before order expiry")),
		CSRHash:   sha256.Sum256(csr.Raw),
	}
	if _, err := store.ReserveMTCOrder(ctx, order.ID,
		order.AccountID, providerID, binding); err != nil {
		t.Fatal(err)
	}
	ref := ledger.ACMEOrderRef{
		RequestID: binding.RequestID, CSRHash: binding.CSRHash,
		OrderID: order.ID, AccountID: order.AccountID,
		ProvisionerID: order.ProvisionerID,
	}
	if err := engine.BindACMEOrder(ref, 2); err != nil {
		t.Fatal(err)
	}
	if _, err := ca.SubmitACMEMTCWithContext(ctx, engine,
		binding.RequestID, providerID, csr,
		provisioner.SignOptions{}, options...); err != nil {
		t.Fatal(err)
	}
	if progressed, err := checkpointWorker.Step(ctx); err != nil || !progressed {
		t.Fatalf("historical checkpoint publication: %v, %v", progressed, err)
	}
	der, err := ca.CompleteMTCWithContext(ctx, engine,
		binding.RequestID, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, found, err := ca.RegisterVerifiedStoredMTC(ctx, engine,
		binding.RequestID, "different-provisioner", time.Now()); err == nil || found {
		t.Fatalf("historical certificate accepted another provisioner: %v, %v", found, err)
	}
	if _, err := store.GetCertificate(ctx, "mtc-"+order.ID); err == nil {
		t.Fatal("historical certificate was stored before ACME reconciliation")
	}
	if delay := time.Until(order.ExpiresAt) + time.Second; delay > 0 {
		time.Sleep(delay)
	}
	service, err := acme.NewMTCCompletionService(store, ca, engine, 2)
	if err != nil {
		t.Fatal(err)
	}
	if examined, err := service.Step(ctx); err != nil || examined != 1 {
		t.Fatalf("historical MTC reconciliation: %d, %v", examined, err)
	}
	resolved, err := store.GetOrder(ctx, order.ID)
	if err != nil || resolved.Status != acme.StatusValid {
		t.Fatalf("historical order was not valid: %v, %v", resolved, err)
	}
	certificate, err := store.GetCertificate(ctx, resolved.CertificateID)
	if err != nil || certificate.Leaf == nil ||
		!bytes.Equal(certificate.Leaf.Raw, der) {
		t.Fatalf("historical DER was not recovered exactly: %v", err)
	}
}

func exerciseExpiredMTCReservation(t *testing.T, ctx context.Context,
	store *acmeNoSQL.DB, ca *authority.Authority, engine *issuer.Issuer,
	accountID, providerID string, csr *x509.CertificateRequest,
	createReadyOrder func(time.Time) *acme.Order,
) {
	t.Helper()
	order := createReadyOrder(time.Now().Add(time.Second))
	binding := acme.MTCOrderBinding{
		RequestID: sha256.Sum256([]byte("expired reservation")),
		CSRHash:   sha256.Sum256(csr.Raw),
	}
	if _, err := store.ReserveMTCOrder(ctx, order.ID,
		accountID, providerID, binding); err != nil {
		t.Fatal(err)
	}
	ref := ledger.ACMEOrderRef{
		RequestID: binding.RequestID,
		CSRHash:   binding.CSRHash, OrderID: order.ID,
		AccountID: order.AccountID, ProvisionerID: order.ProvisionerID,
	}
	if err := engine.BindACMEOrder(ref, 2); err != nil {
		t.Fatal(err)
	}
	// ACME's clock has one-second resolution.
	time.Sleep(2 * time.Second)
	service, err := acme.NewMTCCompletionService(store, ca, engine, 2)
	if err != nil {
		t.Fatal(err)
	}
	if examined, err := service.Step(ctx); err != nil || examined != 1 {
		t.Fatalf("reconcile expired reservation: %d, %v", examined, err)
	}
	resolved, err := store.GetOrder(ctx, order.ID)
	if err != nil || resolved.Status != acme.StatusProcessing ||
		resolved.CertificateID != "" {
		t.Fatalf("expired order state: %v, %v", resolved, err)
	}
	refs, err := engine.ACMEOrdersAfter([32]byte{}, 2)
	if err != nil || len(refs) != 1 || refs[0].OrderID != order.ID {
		t.Fatalf("uncertain expired reference was not retained: %v, %v", refs, err)
	}
}

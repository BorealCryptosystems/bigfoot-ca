//go:build go1.27

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	nosqlDB "github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

type classicTerminalPublicationFailure struct {
	nosqlDB.DB
	failures int
}

func (store *classicTerminalPublicationFailure) GetBounded(bucket, key []byte, limit int) ([]byte, error) {
	return store.DB.(boundedPointGetter).GetBounded(bucket, key, limit)
}

func (store *classicTerminalPublicationFailure) ListPage(bucket, after []byte, limit, valueLimit int) ([]*database.Entry, error) {
	return store.DB.(boundedStorePager).ListPage(bucket, after, limit, valueLimit)
}

func (store *classicTerminalPublicationFailure) Update(tx *database.Tx) error {
	for _, entry := range tx.Operations {
		if entry.Cmd == database.Set && bytes.Equal(entry.Bucket, certTable) {
			store.failures++
			return errors.New("injected terminal publication failure")
		}
	}
	return store.DB.Update(tx)
}

func TestClassicV3TerminalPublicationFailureKeepsSignedResult(t *testing.T) {
	testClassicTerminalPublication(t, nil)
}

func testClassicTerminalPublication(t *testing.T, beforePublish func(*DB, string)) {
	t.Helper()
	ca, provider := newClassicOrderAuthority(t)
	ctx := t.Context()
	store, err := newMigratedACMEStore(t, ca.GetDatabase().(*db.DB).DB)
	if err != nil {
		t.Fatal(err)
	}
	accountKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	account := &acme.Account{
		Key:           &jose.JSONWebKey{Key: &accountKey.PublicKey},
		ProvisionerID: provider.GetID(),
		Status:        acme.StatusValid,
	}
	if err := store.CreateAccount(ctx, account); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	identifier := acme.Identifier{Type: acme.DNS, Value: "example.test"}
	authorization := &acme.Authorization{
		AccountID:  account.ID,
		Status:     acme.StatusValid,
		Identifier: identifier,
		ExpiresAt:  now.Add(time.Hour),
	}
	if err := store.CreateAuthorization(ctx, authorization); err != nil {
		t.Fatal(err)
	}
	const orderID = "terminal-publication-fault-order"
	putIndexedOrder(t, store, &dbOrder{
		ID:               orderID,
		AccountID:        account.ID,
		ProvisionerID:    provider.GetID(),
		Identifiers:      []acme.Identifier{identifier},
		AuthorizationIDs: []string{authorization.ID},
		CreatedAt:        now,
		ExpiresAt:        now.Add(time.Hour),
		Status:           acme.StatusReady,
	})
	requestKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader,
		&x509.CertificateRequest{
			Subject:  pkix.Name{CommonName: "example.test"},
			DNSNames: []string{"example.test"},
		}, requestKey)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil || csr.CheckSignature() != nil {
		t.Fatalf("invalid signed CSR: %v", err)
	}
	underlying := store.db
	fault := &classicTerminalPublicationFailure{DB: underlying}
	store.db = fault
	defer func() { store.db = underlying }()
	order, err := store.GetOrder(ctx, orderID)
	if err != nil {
		t.Fatal(err)
	}
	if err := order.Finalize(ctx, store, csr, ca, provider); err == nil || fault.failures != 1 {
		t.Fatalf("terminal failure was not observed: error=%v failures=%d", err, fault.failures)
	}
	processing, err := store.GetOrder(ctx, orderID)
	if err != nil || processing == nil || processing.Status != acme.StatusProcessing || processing.CertificateID != "" {
		t.Fatalf("publication failure changed order: order=%+v error=%v", processing, err)
	}
	result, raw, err := store.readClassicLocalResult(orderID)
	if err != nil || len(result.ChainDER) < 2 || len(raw) == 0 {
		t.Fatalf("signed result was not durable: result=%+v error=%v", result, err)
	}
	idSource := sha256.Sum256(append([]byte(orderID+"|"), result.IntentDigest[:]...))
	certificateID := hex.EncodeToString(idSource[:])
	if _, err := underlying.Get(certTable, []byte(certificateID)); !nosqlDB.IsErrNotFound(err) {
		t.Fatalf("ACME certificate appeared before publication: %v", err)
	}
	if err := processing.Finalize(ctx, store, csr, ca, provider); err == nil {
		t.Fatal("second finalization accepted a processing order")
	}
	if fault.failures != 1 {
		t.Fatalf("retry attempted another publication: %d", fault.failures)
	}
	_, afterRetry, err := store.readClassicLocalResult(orderID)
	if err != nil || !bytes.Equal(raw, afterRetry) {
		t.Fatalf("retry changed the signed result: %v", err)
	}
	store.db = underlying
	if beforePublish != nil {
		beforePublish(store, orderID)
	}
	completed, err := store.PublishClassicLocalSignedResult(ctx, orderID)
	if err != nil || completed == nil || completed.Status != acme.StatusValid || completed.CertificateID != certificateID {
		t.Fatalf("recovery did not publish exact result: order=%+v error=%v", completed, err)
	}
	certificate, err := store.GetCertificate(ctx, certificateID)
	if err != nil || certificate == nil || certificate.AccountID != account.ID || certificate.OrderID != orderID {
		t.Fatalf("published certificate linkage invalid: certificate=%+v error=%v", certificate, err)
	}
	if !bytes.Equal(certificate.Leaf.Raw, result.ChainDER[0]) ||
		len(certificate.Intermediates) != len(result.ChainDER)-1 {
		t.Fatal("published chain differs from the durable signed result")
	}
	for index, intermediate := range certificate.Intermediates {
		if !bytes.Equal(intermediate.Raw, result.ChainDER[index+1]) {
			t.Fatalf("published intermediate %d differs from signed result", index)
		}
	}
}

// GetBoundedContext exposes the real store's read capability without changing
// this fixture's injected mutation behavior.
func (store *classicTerminalPublicationFailure) GetBoundedContext(ctx context.Context, bucket, key []byte, limit int) ([]byte, error) {
	return store.DB.(database.ContextBoundedReader).GetBoundedContext(ctx, bucket, key, limit)
}

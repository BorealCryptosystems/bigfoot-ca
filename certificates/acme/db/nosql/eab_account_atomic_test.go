// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"path/filepath"
	"sync"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	nosqlDB "github.com/smallstep/nosql"
)

func newEABAccountTestDB(t *testing.T) *DB {
	t.Helper()
	store, err := nosqlDB.New("bbolt", filepath.Join(t.TempDir(), "acme.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("close EAB account store: %v", err)
		}
	})
	db, err := newMigratedACMEStore(t, store)
	if err != nil {
		t.Fatal(err)
	}
	return db
}

func newBoundAccountTestAccount(t *testing.T, provisionerID string) *acme.Account {
	t.Helper()
	key, err := jose.GenerateJWK("EC", "P-256", "ES256", "sig", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	public := key.Public()
	return &acme.Account{
		Key:             &public,
		Status:          acme.StatusValid,
		ProvisionerID:   provisionerID,
		ProvisionerName: "acme",
		LocationPrefix:  "https://ca.example/acme/acme/account/",
	}
}

func TestCreateAccountWithEABBindsPolicyAtomically(t *testing.T) {
	ctx := context.Background()
	db := newEABAccountTestDB(t)
	key, err := db.CreateExternalAccountKey(ctx, "provisioner", "reference")
	if err != nil {
		t.Fatal(err)
	}
	key.Policy = &acme.Policy{
		X509: acme.X509Policy{
			Allowed: acme.PolicyNames{DNSNames: []string{"allowed.example"}},
		},
	}
	if err := db.UpdateExternalAccountKey(ctx, "provisioner", key); err != nil {
		t.Fatal(err)
	}
	forged := *key
	forged.AccountID = "forged-account"
	if err := db.UpdateExternalAccountKey(ctx, "provisioner", &forged); err == nil {
		t.Fatal("separate EAB binding bypassed atomic account creation")
	}
	account := newBoundAccountTestAccount(t, "provisioner")
	if err := db.CreateAccountWithEAB(ctx, account, key); err != nil {
		t.Fatal(err)
	}
	if account.ID == "" {
		t.Fatal("account identifier was not assigned")
	}
	bound, err := db.GetExternalAccountKeyByAccountID(ctx, "provisioner", account.ID)
	if err != nil {
		t.Fatal(err)
	}
	if bound.ID != key.ID || bound.AccountID != account.ID ||
		bound.BoundAt.IsZero() || len(bound.HmacKey) != 0 ||
		bound.Policy == nil ||
		len(bound.Policy.X509.Allowed.DNSNames) != 1 ||
		bound.Policy.X509.Allowed.DNSNames[0] != "allowed.example" {
		t.Fatalf("bound key or policy was not persisted: %+v", bound)
	}
	bound.Policy.X509.Denied.DNSNames = []string{"blocked.example"}
	if err := db.UpdateExternalAccountKey(ctx, "provisioner", bound); err != nil {
		t.Fatalf("update bound EAB policy: %v", err)
	}
	updated, err := db.GetExternalAccountKeyByAccountID(ctx,
		"provisioner", account.ID)
	if err != nil || updated.Policy == nil ||
		len(updated.Policy.X509.Denied.DNSNames) != 1 ||
		updated.Policy.X509.Denied.DNSNames[0] != "blocked.example" {
		t.Fatalf("updated account policy was not found: %v", err)
	}
	keyID, err := acme.KeyToID(account.Key)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := db.GetAccountByKeyID(ctx, keyID)
	if err != nil || loaded.ID != account.ID {
		t.Fatalf("account key index differs: %v", err)
	}
	if err := db.CreateAccountWithEAB(ctx,
		newBoundAccountTestAccount(t, "provisioner"), key); err == nil {
		t.Fatal("bound EAB key was reused")
	}
	if _, err := db.GetExternalAccountKeyByAccountID(ctx,
		"other-provisioner", account.ID); err == nil {
		t.Fatal("cross-provisioner EAB lookup succeeded")
	}
}

func TestCreateAccountWithEABFailureAndCommitUncertainty(t *testing.T) {
	ctx := context.Background()
	db := newEABAccountTestDB(t)
	key, err := db.CreateExternalAccountKey(ctx, "provisioner", "")
	if err != nil {
		t.Fatal(err)
	}
	account := newBoundAccountTestAccount(t, "provisioner")
	store := db.db
	db.db = &transactionBeforeCommitFailure{DB: store}
	if err := db.CreateAccountWithEAB(ctx, account, key); err == nil {
		t.Fatal("failed transaction reported success")
	}
	db.db = store
	if account.ID != "" {
		t.Fatal("failed transaction assigned an account identifier")
	}
	if reread, err := db.GetExternalAccountKey(ctx, "provisioner", key.ID); err != nil || reread.AlreadyBound() {
		t.Fatalf("EAB was consumed by failed transaction: %v", err)
	}
	db.db = &transactionReportedAfterCommit{DB: store}
	if err := db.CreateAccountWithEAB(ctx, account, key); err == nil {
		t.Fatal("uncertain commit was reported as a clean success")
	}
	db.db = store
	keyID, err := acme.KeyToID(account.Key)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := db.GetAccountByKeyID(ctx, keyID)
	if err != nil || loaded.ID == "" {
		t.Fatalf("committed account cannot be recovered by its key: %v", err)
	}
	if _, err := db.GetExternalAccountKeyByAccountID(ctx,
		"provisioner", loaded.ID); err != nil {
		t.Fatalf("committed EAB binding cannot be recovered: %v", err)
	}
	if err := db.CreateAccountWithEAB(ctx,
		newBoundAccountTestAccount(t, "provisioner"), key); err == nil {
		t.Fatal("uncertain committed EAB key was reused")
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if err := db.CreateAccountWithEAB(cancelled,
		newBoundAccountTestAccount(t, "provisioner"), key); err == nil {
		t.Fatal("cancelled EAB creation was accepted")
	}
}

func TestCreateAccountWithEABConcurrentClaims(t *testing.T) {
	ctx := context.Background()
	db := newEABAccountTestDB(t)
	key, err := db.CreateExternalAccountKey(ctx, "provisioner", "")
	if err != nil {
		t.Fatal(err)
	}
	second, err := New(db.db)
	if err != nil {
		t.Fatal(err)
	}
	accounts := [2]*acme.Account{
		newBoundAccountTestAccount(t, "provisioner"),
		newBoundAccountTestAccount(t, "provisioner"),
	}
	keys := [2]*acme.ExternalAccountKey{key, nil}
	keys[1], err = second.GetExternalAccountKey(ctx, "provisioner", key.ID)
	if err != nil {
		t.Fatal(err)
	}
	clients := [2]*DB{db, second}
	var results [2]error
	start := make(chan struct{})
	var workers sync.WaitGroup
	for i := range clients {
		workers.Add(1)
		go func(index int) {
			defer workers.Done()
			<-start
			results[index] = clients[index].CreateAccountWithEAB(
				ctx, accounts[index], keys[index])
		}(i)
	}
	close(start)
	workers.Wait()
	successes := 0
	for _, err := range results {
		if err == nil {
			successes++
		}
	}
	if successes != 1 {
		t.Fatalf("one EAB key produced %d successful account claims: %v",
			successes, results)
	}
	for i, account := range accounts {
		keyID, err := acme.KeyToID(account.Key)
		if err != nil {
			t.Fatal(err)
		}
		found, err := db.GetAccountByKeyID(ctx, keyID)
		if results[i] == nil {
			if err != nil || found.ID != account.ID {
				t.Fatalf("winning account is missing: %v", err)
			}
		} else if !acme.IsErrNotFound(err) {
			t.Fatalf("losing account was partially stored: %v", err)
		}
	}
}

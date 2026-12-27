// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"math/big"
	"os"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	storage "github.com/smallstep/nosql"
)

// This exercises the ACME persistence operations across two independent handles
// backed by the same real SQL server. It does not simulate the ACME HTTP server.
func TestBigfootSQLACMELifecycleAcrossConnections(t *testing.T) {
	configureSQLTestMySQLTLS(t)
	configured := false
	for _, backend := range []struct {
		name string
		env  string
	}{
		{name: "postgresql", env: "BIGFOOT_SQL_TEST_POSTGRES_DSN"},
		{name: "mysql", env: "BIGFOOT_SQL_TEST_MYSQL_DSN"},
	} {
		dsn := os.Getenv(backend.env)
		if dsn == "" {
			continue
		}
		configured = true
		t.Run(backend.name, func(t *testing.T) {
			stores := make([]storage.DB, 2)
			clients := make([]*DB, 2)
			for i := range stores {
				var err error
				stores[i], err = storage.New(backend.name, dsn)
				if err != nil {
					t.Fatalf("open SQL handle %d: %v", i, err)
				}
				t.Cleanup(func() {
					if err := stores[i].Close(); err != nil {
						t.Errorf("close SQL handle %d: %v", i, err)
					}
				})
				clients[i], err = newMigratedACMEStore(t, stores[i])
				if err != nil {
					t.Fatalf("open ACME adapter %d: %v", i, err)
				}
			}
			for i, client := range clients {
				if !client.accountKeyRollover || !client.popSupported ||
					!client.slhFinalizationSupported || !client.sqlShared ||
					client.mtcLifecycleSupported || client.db != stores[i] {
					t.Fatal("shared adapter changed its capabilities or owner handle")
				}
			}
			runSQLACMELifecycle(t, clients[0], clients[1])
		})
	}
	if !configured {
		t.Skip("no isolated SQL integration database configured")
	}
}

func runSQLACMELifecycle(t *testing.T, writer, reader *DB) {
	t.Helper()
	ctx := context.Background()
	provisionerID, err := randID()
	if err != nil {
		t.Fatal(err)
	}
	account := &acme.Account{
		Key:             rolloverInteractionKey(t),
		Status:          acme.StatusValid,
		ProvisionerID:   provisionerID,
		ProvisionerName: "acme",
	}
	ref, err := randID()
	if err != nil {
		t.Fatal(err)
	}
	eak, err := writer.CreateExternalAccountKey(ctx, provisionerID, ref)
	if err != nil {
		t.Fatalf("create external account key: %v", err)
	}
	if err := writer.CreateAccountWithEAB(ctx, account, eak); err != nil {
		t.Fatalf("create bound account: %v", err)
	}
	storedAccount, err := reader.GetAccount(ctx, account.ID)
	if err != nil || storedAccount.ID != account.ID {
		t.Fatalf("read account from second connection: %v", err)
	}
	account.Contact = []string{"mailto:sql-test@example.invalid"}
	if err := reader.UpdateAccount(ctx, account); err != nil {
		t.Fatalf("update account: %v", err)
	}
	storedAccount, err = writer.GetAccount(ctx, account.ID)
	if err != nil || len(storedAccount.Contact) != 1 {
		t.Fatalf("read updated account: %v", err)
	}

	nonce, err := writer.CreateNonce(ctx)
	if err != nil {
		t.Fatalf("create nonce: %v", err)
	}
	if err := reader.DeleteNonce(ctx, nonce); err != nil {
		t.Fatalf("consume nonce: %v", err)
	}
	if err := writer.DeleteNonce(ctx, nonce); err == nil {
		t.Fatal("replayed nonce was accepted")
	} else {
		var problem *acme.Error
		if !errors.As(err, &problem) || problem.Type != acme.NewError(acme.ErrorBadNonceType, "").Type {
			t.Fatalf("replayed nonce was refused for an unexpected reason: %v", err)
		}
	}
	dpop := map[string]any{"token": "sql-test-dpop"}
	if err := writer.CreateDpopToken(ctx, account.ID, dpop); err != nil {
		t.Fatalf("create Wire DPoP token: %v", err)
	}
	gotDpop, err := reader.GetDpopToken(ctx, account.ID)
	if err != nil || gotDpop["token"] != dpop["token"] {
		t.Fatalf("read Wire DPoP token: %v", err)
	}
	oidc := map[string]any{"token": "sql-test-oidc"}
	if err := writer.CreateOidcToken(ctx, account.ID, oidc); err != nil {
		t.Fatalf("create Wire OIDC token: %v", err)
	}
	gotOidc, err := reader.GetOidcToken(ctx, account.ID)
	if err != nil || gotOidc["token"] != oidc["token"] {
		t.Fatalf("read Wire OIDC token: %v", err)
	}

	gotEAK, err := reader.GetExternalAccountKeyByReference(ctx, provisionerID, ref)
	if err != nil || gotEAK.ID != eak.ID {
		t.Fatalf("resolve EAB reference: %v", err)
	}
	if _, err := reader.GetExternalAccountKey(ctx, "other-provisioner", eak.ID); err == nil {
		t.Fatal("EAB key was visible to another provisioner")
	} else {
		var problem *acme.Error
		if !errors.As(err, &problem) || problem.Type != acme.NewError(acme.ErrorUnauthorizedType, "").Type {
			t.Fatalf("EAB cross-provisioner access was refused for an unexpected reason: %v", err)
		}
	}
	keys, _, err := reader.GetExternalAccountKeys(ctx, provisionerID, "", 10)
	if err != nil || len(keys) != 1 || keys[0].ID != eak.ID {
		t.Fatalf("list EAB keys: %v", err)
	}
	bound, err := reader.GetExternalAccountKeyByAccountID(ctx, provisionerID, account.ID)
	if err != nil || bound.ID != eak.ID {
		t.Fatalf("resolve bound EAB key: %v", err)
	}
	if err := writer.DeleteExternalAccountKey(ctx, provisionerID, eak.ID); err != nil {
		t.Fatalf("delete EAB key: %v", err)
	}
	if _, err := reader.GetExternalAccountKey(ctx, provisionerID, eak.ID); !errors.Is(err, acme.ErrNotFound) {
		t.Fatalf("deleted EAB key lookup returned an unexpected result: %v", err)
	}

	challenge := &acme.Challenge{
		AccountID: account.ID,
		Type:      acme.HTTP01,
		Status:    acme.StatusPending,
		Token:     "sql-integration",
	}
	if err := writer.CreateChallenge(ctx, challenge); err != nil {
		t.Fatalf("create challenge: %v", err)
	}
	authz := &acme.Authorization{
		AccountID:  account.ID,
		Identifier: acme.Identifier{Type: "dns", Value: "sql-test.example.invalid"},
		Status:     acme.StatusPending,
		ExpiresAt:  time.Now().Add(time.Hour),
		Challenges: []*acme.Challenge{challenge},
	}
	if err := reader.CreateAuthorization(ctx, authz); err != nil {
		t.Fatalf("create authorization: %v", err)
	}
	gotAuthz, err := writer.GetAuthorization(ctx, authz.ID)
	if err != nil || len(gotAuthz.Challenges) != 1 || gotAuthz.Challenges[0].ID != challenge.ID {
		t.Fatalf("read authorization and challenge: %v", err)
	}
	challenge.Status = acme.StatusValid
	if err := reader.UpdateChallenge(ctx, challenge); err != nil {
		t.Fatalf("update challenge: %v", err)
	}
	gotChallenge, err := writer.GetChallenge(ctx, challenge.ID, authz.ID)
	if err != nil || gotChallenge.Status != acme.StatusValid {
		t.Fatalf("read updated challenge: %v", err)
	}
	authz.Status = acme.StatusValid
	if err := writer.UpdateValidatedAuthorization(ctx, authz); err != nil {
		t.Fatalf("update authorization: %v", err)
	}
	authzs, err := reader.GetAuthorizationsByAccountID(ctx, account.ID)
	if err != nil || len(authzs) != 1 || authzs[0].Status != acme.StatusValid {
		t.Fatalf("list account authorizations: %v", err)
	}

	order := &acme.Order{
		AccountID:        account.ID,
		ProvisionerID:    provisionerID,
		Status:           acme.StatusPending,
		ExpiresAt:        time.Now().Add(time.Hour),
		Identifiers:      []acme.Identifier{authz.Identifier},
		AuthorizationIDs: []string{authz.ID},
	}
	if err := reader.CreateOrder(ctx, order); err != nil {
		t.Fatalf("create order: %v", err)
	}
	gotOrder, err := writer.GetOrder(ctx, order.ID)
	if err != nil || gotOrder.AccountID != account.ID {
		t.Fatalf("read order: %v", err)
	}
	orders, err := writer.GetAllOrdersByAccountID(ctx, account.ID)
	if err != nil || len(orders) != 1 || orders[0] != order.ID {
		t.Fatalf("list account orders: %v", err)
	}

	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate certificate test key: %v", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatalf("generate certificate test serial: %v", err)
	}
	if serial.Sign() == 0 {
		serial.SetInt64(1)
	}
	template := &x509.Certificate{
		SerialNumber: serial,
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, publicKey, privateKey)
	if err != nil {
		t.Fatalf("create certificate fixture: %v", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse generated certificate: %v", err)
	}
	certificate := &acme.Certificate{AccountID: account.ID, OrderID: order.ID, Leaf: leaf}
	if err := writer.CreateCertificate(ctx, certificate); err == nil {
		t.Fatal("direct certificate storage bypassed v3 finalization")
	}
	if _, err := reader.GetCertificateBySerial(ctx, leaf.SerialNumber.String()); err == nil {
		t.Fatal("rejected direct certificate was indexed")
	}
	order.Status = acme.StatusValid
	order.CertificateID = "unpublished-certificate"
	if err := writer.UpdateOrder(ctx, order); err == nil {
		t.Fatal("direct order update bypassed v3 finalization")
	}
	gotOrder, err = reader.GetOrder(ctx, order.ID)
	if err != nil || gotOrder.CertificateID != "" || gotOrder.Status != acme.StatusPending {
		t.Fatalf("rejected order update changed durable order: %v", err)
	}
	orders, err = reader.GetOrdersByAccountID(ctx, account.ID)
	if err != nil || len(orders) != 1 || orders[0] != order.ID {
		t.Fatalf("pending order was lost from account list: %v", err)
	}
	account.Status = acme.StatusDeactivated
	if err := writer.UpdateAccount(ctx, account); err != nil {
		t.Fatalf("deactivate account: %v", err)
	}
	storedAccount, err = reader.GetAccount(ctx, account.ID)
	if err != nil || storedAccount.Status != acme.StatusDeactivated {
		t.Fatalf("read deactivated account: %v", err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	canceledNonce, err := writer.CreateNonce(canceled)
	switch {
	case err == nil:
		if err := reader.DeleteNonce(ctx, canceledNonce); err != nil {
			t.Fatalf("nonce written after cancellation was not visible: %v", err)
		}
		t.Log("canceled context did not stop the inherited nosql write")
	case errors.Is(err, context.Canceled):
		t.Log("canceled context stopped the SQL write")
	default:
		t.Fatalf("canceled write returned an unrelated error: %v", err)
	}
}

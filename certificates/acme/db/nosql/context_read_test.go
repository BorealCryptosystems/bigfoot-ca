// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	storage "github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
	"github.com/smallstep/nosql/testutil"
)

func TestACMEBoundedContextLocal(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			store, err := storage.New(driver, filepath.Join(t.TempDir(), "read.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := store.Close(); err != nil {
					t.Error(err)
				}
			})
			exerciseACMEBoundedContext(t, store)
		})
	}
}

func TestACMEBoundedContextShared(t *testing.T) {
	for _, backend := range testutil.SQLBackends(t) {
		t.Run(backend.Name, func(t *testing.T) {
			store, err := storage.New(backend.Name, backend.DSN)
			if err != nil {
				t.Fatal("cannot open isolated store")
			}
			t.Cleanup(func() {
				if err := store.Close(); err != nil {
					t.Error("cannot close isolated store")
				}
			})
			exerciseACMEBoundedContext(t, store)
		})
	}
}

func exerciseACMEBoundedContext(t *testing.T, store storage.DB) {
	t.Helper()
	leaf, err := pemutil.ReadCertificate("../../../authority/testdata/certs/foo.crt")
	if err != nil {
		t.Fatal(err)
	}
	const id = "context-read-record"
	for _, wrapped := range []bool{false, true} {
		name := "direct"
		var owner storage.DB = store
		if wrapped {
			name = "authority"
			owner = &authoritydb.DB{DB: store}
		}
		t.Run(name, func(t *testing.T) {
			adapter, err := New(owner)
			if err != nil {
				t.Fatal(err)
			}
			for _, fixture := range []struct {
				table  []byte
				record any
			}{
				{accountTable, &dbAccount{ID: id}},
				{authzTable, &dbAuthz{ID: id, AccountID: id, ChallengeIDs: []string{}}},
				{challengeTable, &dbChallenge{ID: id, AccountID: id}},
				{wireDpopTokenTable, &dbDpopToken{ID: id, Content: []byte(`{"ok":true}`)}},
				{wireOidcTokenTable, &dbOidcToken{ID: id, Content: []byte(`{"ok":true}`)}},
				{externalAccountKeyTable, &dbExternalAccountKey{ID: id, ProvisionerID: "reader", AccountID: id, BoundAt: time.Now().UTC()}},
				{certTable, &dbCert{ID: id, AccountID: id, OrderID: id, Leaf: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})}},
			} {
				data, err := json.Marshal(fixture.record)
				if err != nil {
					t.Fatal(err)
				}
				if err := store.Set(fixture.table, []byte(id), data); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if err := store.Del(fixture.table, []byte(id)); err != nil {
						t.Error(err)
					}
				})
			}
			for _, table := range [][]byte{accountByKeyIDTable, externalAccountKeyByAccountIDTable} {
				if err := store.Set(table, []byte(id), []byte(id)); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if err := store.Del(table, []byte(id)); err != nil {
						t.Error(err)
					}
				})
			}
			serial := leaf.SerialNumber.String()
			serialWire, err := json.Marshal(dbSerial{Serial: serial, CertificateID: id})
			if err != nil {
				t.Fatal(err)
			}
			if err := store.Set(certBySerialTable, []byte(serial), serialWire); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := store.Del(certBySerialTable, []byte(serial)); err != nil {
					t.Error(err)
				}
			})
			cases := []struct {
				name string
				read func(context.Context, string) (bool, error)
			}{
				{"account-index", func(ctx context.Context, key string) (bool, error) {
					got, err := adapter.getAccountIDByKeyID(ctx, key)
					return got == id, err
				}},
				{"account", func(ctx context.Context, key string) (bool, error) {
					got, err := adapter.getDBAccount(ctx, key)
					return got != nil && got.ID == id, err
				}},
				{"authorization", func(ctx context.Context, key string) (bool, error) {
					got, err := adapter.getDBAuthz(ctx, key)
					return got != nil && got.ID == id, err
				}},
				{"challenge", func(ctx context.Context, key string) (bool, error) {
					got, err := adapter.getDBChallenge(ctx, key)
					return got != nil && got.ID == id, err
				}},
				{"external-account", func(ctx context.Context, key string) (bool, error) {
					got, err := adapter.getDBExternalAccountKey(ctx, key)
					return got != nil && got.ID == id, err
				}},
				{"external-account-index", func(ctx context.Context, key string) (bool, error) {
					got, err := adapter.GetExternalAccountKeyByAccountID(ctx, "reader", key)
					return got != nil && got.ID == id, err
				}},
				{"pop-account", func(ctx context.Context, key string) (bool, error) {
					got, err := adapter.getPoPDBAccount(ctx, key)
					return got != nil && got.ID == id, err
				}},
				{"pop-authorization", func(ctx context.Context, key string) (bool, error) {
					got, err := adapter.getPoPDBAuthz(ctx, key)
					return got != nil && got.ID == id, err
				}},
				{"pop-challenge", func(ctx context.Context, key string) (bool, error) {
					got, err := adapter.getPoPDBChallenge(ctx, key)
					return got != nil && got.ID == id, err
				}},
				{"pop-certificate", func(ctx context.Context, key string) (bool, error) {
					got, err := adapter.getPoPCertificate(ctx, key)
					return got != nil && got.ID == id && got.Leaf.Equal(leaf), err
				}},
				{"certificate", func(ctx context.Context, key string) (bool, error) {
					got, err := adapter.GetCertificate(ctx, key)
					return got != nil && got.ID == id && got.Leaf.Equal(leaf), err
				}},
				{"certificate-serial", func(ctx context.Context, key string) (bool, error) {
					if key == id {
						key = serial
					}
					got, err := adapter.GetCertificateBySerial(ctx, key)
					return got != nil && got.ID == id && got.Leaf.Equal(leaf), err
				}},
				{"dpop-token", func(ctx context.Context, key string) (bool, error) {
					got, err := adapter.getDBDpopToken(ctx, key)
					return got != nil && got.ID == id, err
				}},
				{"oidc-token", func(ctx context.Context, key string) (bool, error) {
					got, err := adapter.getDBOidcToken(ctx, key)
					return got != nil && got.ID == id, err
				}},
			}
			cancelled, cancel := context.WithCancel(t.Context())
			cancel()
			expired, release := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
			defer release()
			for _, scenario := range cases {
				t.Run(scenario.name, func(t *testing.T) {
					if correct, err := scenario.read(t.Context(), id); !correct || err != nil {
						t.Fatalf("wrong stored result: %v", err)
					}
					if correct, err := scenario.read(t.Context(), "absent-read-record"); correct || err == nil {
						t.Fatal("missing record accepted")
					}
					for _, ctx := range []context.Context{cancelled, expired} {
						for _, key := range []string{id, "absent-read-record"} {
							correct, err := scenario.read(ctx, key)
							if correct || !errors.Is(err, ctx.Err()) || errors.Is(err, acme.ErrNotFound) || storage.IsErrNotFound(err) {
								t.Fatalf("cancelled read lost cause: %v", err)
							}
						}
					}
					if correct, err := scenario.read(nil, id); correct || err == nil {
						t.Fatal("nil context accepted")
					}
				})
			}
			t.Run("missing-capability", func(t *testing.T) {
				var hidden storage.DB = contextlessStore{store}
				if wrapped {
					hidden = &authoritydb.DB{DB: hidden}
				}
				adapter.db = hidden
				_, err := adapter.getDBAccount(t.Context(), id)
				if !errors.Is(err, database.ErrOpNotSupported) {
					t.Fatalf("missing capability bypassed: %v", err)
				}
			})
		})
	}
}

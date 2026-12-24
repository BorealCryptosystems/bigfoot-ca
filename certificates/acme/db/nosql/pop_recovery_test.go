// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
	"github.com/smallstep/nosql"
)

func TestPoPInterruptedFinalizationReconcilesAfterReopen(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		for _, mode := range []string{"abort", "deactivate-signed", "reopen", "signed", "signed-expired", "signed-sweep", "transient-recovery"} {
			t.Run(driver+"/"+mode, func(t *testing.T) {
				path := filepath.Join(t.TempDir(), "recovery.db")
				store, err := nosql.New(driver, path)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = store.Close() })
				initial, err := newMigratedACMEStore(t, store)
				if err != nil {
					t.Fatal(err)
				}
				if err := initial.ConfigurePoP(1, 1, 32<<10); err != nil {
					t.Fatal(err)
				}
				key, err := mlkem.Generate(mlkem.MLKEM512)
				if err != nil {
					t.Fatal(err)
				}
				defer key.Destroy()
				publicKey, err := key.PublicKey()
				if err != nil {
					t.Fatal(err)
				}
				spki, err := mlkem.MarshalSPKI(publicKey)
				if err != nil {
					t.Fatal(err)
				}
				expires := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
				if mode == "signed-expired" {
					expires = time.Now().Add(-time.Hour).UTC().Truncate(time.Second)
				}
				put := func(table []byte, id string, value any) {
					t.Helper()
					encoded, err := json.Marshal(value)
					if err != nil {
						t.Fatal(err)
					}
					if err := store.Set(table, []byte(id), encoded); err != nil {
						t.Fatal(err)
					}
				}
				accountPublic := newPoPAccountKey(t)
				put(accountTable, "account", dbAccount{
					Key: accountPublic,
					ID:  "account", Status: acme.StatusValid,
					ProvisionerID: "provisioner",
				})
				putIndexedOrder(t, initial, &dbOrder{
					ID: "order", AccountID: "account",
					ProvisionerID:    "provisioner",
					AuthorizationIDs: []string{"authz"},
					Identifiers:      []acme.Identifier{{Type: acme.PoP}},
					Status:           acme.StatusProcessing,
					CreatedAt:        expires.Add(-time.Hour),
					ExpiresAt:        expires,
					PoP: &acme.PoPOrderBinding{
						AccountKeyID: poPKeyID(t, accountPublic),
						SubjectSPKI:  spki, Profile: mlkem.MLKEM512,
						ProvisionerName: "provisioner",
						OrderPayload:    sha256.Sum256([]byte("order")),
					},
				})
				put(authzTable, "authz", dbAuthz{
					ID: "authz", AccountID: "account",
					Identifier: acme.Identifier{Type: acme.PoP}, ExpiresAt: expires,
					ChallengeIDs: []string{"challenge"},
					Status:       acme.StatusValid, PoPOrderID: "order",
				})
				put(challengeTable, "challenge", dbChallenge{
					ID: "challenge", AccountID: "account",
					Type: acme.POP01, Status: acme.StatusValid,
					PoPOrderID: "order", PoPAuthzID: "authz", PoPSlot: 0,
				})
				put(popActiveTable, "0", popActiveRef{
					Version: 1, OrderID: "order",
					ChallengeID: "challenge", ExpiresAt: expires,
				})
				put(popAccountActiveTable, "account", []popAccountRef{{
					Slot: 0, OrderID: "order", ChallengeID: "challenge",
				}})
				put(popTraceTable, "order", popTrace{
					Request:  testPoPRequest(),
					Decision: testPoPDecision(),
					Version:  3, Phase: popTraceReserved,
					OrderID: "order", AccountID: "account",
					ProvisionerID: "provisioner", FinalizerID: "token",
					Slot: 0, UpdatedAt: time.Now().UTC(),
				})
				if mode == "signed" || mode == "signed-expired" ||
					mode == "signed-sweep" ||
					mode == "deactivate-signed" {
					put(popTraceTable, "order", popTrace{
						Request:  testPoPRequest(),
						Decision: testPoPDecision(),
						Version:  3, Phase: popTraceSigned,
						OrderID: "order", AccountID: "account",
						ProvisionerID: "provisioner", FinalizerID: "token",
						Slot: 0, Serial: "1", Engaged: true,
						DERHash:   sha256.Sum256([]byte("missing DER")),
						UpdatedAt: time.Now().UTC(),
					})
				}
				index, err := initial.buildPoPCapacityIndex(1, 32<<10)
				if err != nil {
					t.Fatal(err)
				}
				put(popMetadataTable, popIndexKey, index)
				if mode == "abort" {
					requirePoPTraceCounts(t, store, 1, 0)
				}
				if mode == "signed-sweep" {
					if err := initial.ReconcilePoP(context.Background(),
						time.Now()); err != nil {
						t.Fatal(err)
					}
					if err := initial.SweepPoPBatch(context.Background(),
						expires.Add(time.Second), 0, 1); err != nil {
						t.Fatal(err)
					}
					expiredOrder, err := initial.getDBOrder(context.Background(), "order")
					if err != nil || expiredOrder.Status != acme.StatusInvalid || expiredOrder.CertificateID != "" {
						t.Fatalf("incident order remained eligible: %v", err)
					}
					trace, err := initial.readPoPTrace("order")
					if err != nil || trace.Phase != popTraceIncident ||
						trace.DERHash == [sha256.Size]byte{} {
						t.Fatalf("sweep lost signed incident identity: %v", err)
					}
					if err := initial.ConfigurePoP(1, 1, 32<<10); err != nil {
						t.Fatalf("sweep evicted signed incident capacity: %v", err)
					}
					requirePoPTraceCounts(t, store, 0, 1)
					if err := store.Close(); err != nil {
						t.Fatal(err)
					}
					return
				}
				if mode == "deactivate-signed" {
					account, err := initial.GetAccount(context.Background(), "account")
					if err != nil {
						t.Fatal(err)
					}
					account.Status = acme.StatusDeactivated
					if err := initial.UpdateAccount(context.Background(), account); err != nil {
						t.Fatal(err)
					}
					if err := initial.ReconcilePoP(context.Background(), time.Now()); err != nil {
						t.Fatal(err)
					}
					expiredOrder, err := initial.getDBOrder(context.Background(), "order")
					if err != nil || expiredOrder.Status != acme.StatusInvalid || expiredOrder.CertificateID != "" {
						t.Fatalf("incident order remained eligible: %v", err)
					}
					trace, err := initial.readPoPTrace("order")
					if err != nil || trace.Phase != popTraceIncident {
						t.Fatalf("signed reservation was not kept as an incident: %v", err)
					}
					if _, err := initial.readPoPSlot(0); !nosql.IsErrNotFound(err) {
						t.Fatalf("deactivated slot remained active: %v", err)
					}
					if err := initial.ConfigurePoP(1, 1, 32<<10); err != nil {
						t.Fatalf("incident was not counted at startup: %v", err)
					}
					if err := store.Close(); err != nil {
						t.Fatal(err)
					}
					return
				}
				if mode == "transient-recovery" {
					initial.popFinalizers = map[string]string{"order": "token"}
					initial.popStarted = true
					if err := initial.ReconcilePoP(context.Background(),
						time.Now()); err != nil {
						t.Fatal(err)
					}
					order, err := initial.getDBOrder(context.Background(), "order")
					if err != nil || order.Status != acme.StatusProcessing ||
						!initial.popReady {
						t.Fatalf("live recovery aborted a processing order: %v", err)
					}
					if _, err := initial.readPoPSlot(0); err != nil {
						t.Fatalf("live recovery removed processing slot: %v", err)
					}
					initial.EndPoPFinalizer("order", "wrong-token")
					if err := initial.SweepPoPBatch(context.Background(),
						time.Now(), 0, 1); err != nil {
						t.Fatalf("foreign finalizer released an active slot: %v", err)
					}
					initial.EndPoPFinalizer("order", "token")
					if err := initial.SweepPoPBatch(context.Background(),
						time.Now(), 0, 1); err != nil {
						t.Fatalf("abandoned reservation was not reconciled: %v", err)
					}
					if _, err := initial.readPoPSlot(0); !nosql.IsErrNotFound(err) {
						t.Fatalf("abandoned reservation retained its slot: %v", err)
					}
					if err := store.Close(); err != nil {
						t.Fatal(err)
					}
					return
				}
				if mode == "abort" {
					initial.popFinalizers = map[string]string{"order": "token"}
					if err := initial.AbortPoPOrder(context.Background(),
						"account", "provisioner", "order", "token"); err != nil {
						t.Fatal(err)
					}
					order, err := initial.getDBOrder(context.Background(), "order")
					if err != nil || order.Status != acme.StatusInvalid {
						t.Fatalf("abort left order processing: %v", err)
					}
					if _, err := initial.readPoPSlot(0); !nosql.IsErrNotFound(err) {
						t.Fatalf("abort retained active slot: %v", err)
					}
					if err := store.Close(); err != nil {
						t.Fatal(err)
					}
					return
				}
				if err := store.Close(); err != nil {
					t.Fatal(err)
				}
				reopened, err := nosql.New(driver, path)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = reopened.Close() })
				db, err := New(reopened)
				if err != nil {
					t.Fatal(err)
				}
				if err := db.ConfigurePoP(1, 1, 32<<10); err != nil {
					t.Fatal(err)
				}
				if err := db.ReconcilePoP(context.Background(), time.Now()); err != nil {
					t.Fatal(err)
				}
				order, err := db.getDBOrder(context.Background(), "order")
				if mode == "signed-expired" {
					if err != nil || order.Status != acme.StatusInvalid || order.CertificateID != "" {
						t.Fatalf("expired signed order is not terminal: %v", err)
					}
					trace, err := db.readPoPTrace("order")
					if err != nil || trace.Phase != popTraceIncident {
						t.Fatalf("expired signed trace was not retained: %v", err)
					}
					if _, err := db.readPoPSlot(0); !nosql.IsErrNotFound(err) {
						t.Fatalf("expired signed slot remained active: %v", err)
					}
					return
				}
				if mode == "signed" {
					if err != nil || order.Status != acme.StatusProcessing {
						t.Fatalf("signed order was invalidated: %v", err)
					}
					if _, err := db.readPoPSlot(0); err != nil {
						t.Fatalf("signed order lost its slot: %v", err)
					}
					if err := db.RecoverSignedPoPBatch(context.Background(),
						time.Now(), 0, 1,
						func(context.Context, string, []*x509.Certificate) error {
							t.Fatal("corrupt DER reached the authority store")
							return nil
						}); err == nil {
						t.Fatal("signed order without DER was recovered")
					}
					return
				}
				if err != nil || order.Status != acme.StatusInvalid {
					t.Fatalf("orphaned finalization remained active: %v", err)
				}
				if _, err := db.readPoPSlot(0); !nosql.IsErrNotFound(err) {
					t.Fatalf("orphaned proof slot remained: %v", err)
				}
			})
		}
	}
}

func requirePoPTraceCounts(t *testing.T, store nosql.DB, reserved, incidents int) {
	t.Helper()
	ctx := t.Context()
	adapter, err := NewForOfflineV3IndexAudit(ctx, &authoritydb.DB{DB: store}, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	status, err := adapter.InspectPoPOffline(ctx, &config.ACMEPoPConfig{
		MaxActiveOrders:      1,
		MaxActivePerAccount:  1,
		MaxStoredOrderBytes:  32 << 10,
		SweepBatchSize:       1,
		SweepIntervalSeconds: 30,
	}, "", "")
	if err != nil || status.Used != 1 || status.Reserved != reserved || status.RetainedIncidents != incidents {
		t.Fatalf("incorrect offline PoP trace counters: %+v (%v)", status, err)
	}
}
